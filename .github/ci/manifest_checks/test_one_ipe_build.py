"""Refusal proofs for `manifest_checks.one_ipe_build`."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks.testkit import (
    _IB_CONSUMER_RUN,
    _IB_FILES,
    _IB_OK,
    _load,
    _write,
    check_one_ipe_build,
)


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
        check_one_ipe_build(_load(model.REPO_ROOT, errors), errors)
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
