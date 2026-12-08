"""Refusal proofs for `manifest_checks.release_parity`."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import release_parity
from manifest_checks.testkit import (
    _CHECKOUT,
    _RT_ACTION,
    _RT_APT,
    _RT_APT_RUN,
    _RT_CI,
    _RT_MANUAL,
    _RT_RELEASE,
    _RT_TOOLCHAIN,
    _load,
    _write,
    check_release_target_parity,
)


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
        check_release_target_parity(_load(model.REPO_ROOT, errors), errors)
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

        self.assertIs(release_parity.RELEASE_FEATURE, release_build.RELEASE_FEATURE)
        self.assertEqual(release_parity._RELEASE_PACKAGES, "-p ipe -p ipe-ffi-inspector")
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
        allowed = {(a.side.value, a.key, a.value) for a in release_parity.ALLOWED_ENV_DIFFERENCES}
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
