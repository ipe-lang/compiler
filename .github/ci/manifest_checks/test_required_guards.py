"""Refusal proofs for `manifest_checks.required_guards`."""

from __future__ import annotations


from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import references
from manifest_checks import required_guards
from manifest_checks import shared as shared_mod
from manifest_checks.testkit import (
    _GuardFixture,
    _MAIN,
    _RG_CLASSIFY,
    _RG_DECIDE,
    _RG_MIRROR_A,
    _RG_MIRROR_B,
    _RG_UNADMITTED_JOB_GUARDS,
    _RG_VERDICT,
    _SHA40,
    _load,
    _rg_job,
    _rg_wf,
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
        row = {pin: shared_mod.ScriptAction(frozenset({"run", "prepare"}), "fails on a failed script")}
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
        ok = shared_mod.ScriptAction(frozenset({"run"}), "fails on a failed script")
        self.assertPasses(wf, inline=inline, actions={pin: ok})
        self.assertRefused("SCRIPT_ACTION_ROW_INVALID", wf, inline=inline,
                           actions={pin: shared_mod.ScriptAction(frozenset({"run"}), " ")})
        self.assertRefused("SCRIPT_ACTION_ROW_INVALID", wf, inline=inline, actions={pin: ok, "vendor/vm@v1": ok})
        self.assertRefused(
            "SCRIPT_ACTION_ROW_INVALID", wf, inline=inline,
            actions={pin: ok, "vendor/other@3d3c42e5aac5ba805825da76410c181273ba90b1": ok},
        )

    def test_live_script_actions_admit_no_failure_swallowing_input(self) -> None:
        self.assertTrue(shared_mod.SCRIPT_ACTIONS)
        for uses, row in shared_mod.SCRIPT_ACTIONS.items():
            with self.subTest(uses=uses):
                self.assertRegex(uses, shared_mod.PINNED_REMOTE_USES_RE)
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
        row = {pin: shared_mod.ScriptAction(frozenset({"run"}), "fails on a failed script")}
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
        wfs = _load(model.REPO_ROOT, errors)
        raw = model.load_manifest()["checks"]
        typed = references.check_manifest_references(wfs, raw, [])
        required_guards.check_required_guards(wfs, typed, raw, errors)
        self.assertEqual(errors, [])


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
