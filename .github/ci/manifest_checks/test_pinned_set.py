"""Refusal proofs for `manifest_checks.pinned_set`."""

from __future__ import annotations

import os
import tempfile
import textwrap
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import pinned_set
from manifest_checks import references
from manifest_checks.testkit import _AUDIT_RUN, _load, _write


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
        typed = [model.ManifestEntry.parse(e) for e in raw]
        pinned_set.check_pinned_set_audited(wfs, typed, found, root=self.root)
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
        typed = [model.ManifestEntry.parse(e) for e in (leg, other)]
        pinned_set.check_pinned_set_audited(wfs, typed, found, root=self.root)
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
        pinned_set.check_pinned_set_audited(
            wfs, [model.ManifestEntry.parse(e) for e in raw], found, root=self.root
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
        pinned_set.check_pinned_set_audited(
            wfs, [model.ManifestEntry.parse(e) for e in raw], found, root=self.root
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
                pinned_set.check_pinned_set_audited(
                    wfs, [model.ManifestEntry.parse(e) for e in raw], found, root=self.root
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
        wfs = _load(model.REPO_ROOT, errors)
        manifest = model.read_manifest(model.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else []
        typed = references.check_manifest_references(wfs, entries, errors)
        pinned_set.check_pinned_set_audited(wfs, typed, errors)
        self.assertEqual(errors, [])
