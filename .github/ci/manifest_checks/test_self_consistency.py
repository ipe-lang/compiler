"""Refusal proofs for `manifest_checks.self_consistency` (check 2)."""

from __future__ import annotations

import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import self_consistency


def _errors(*entries: dict) -> list[str]:
    """Check 2 over a manifest of exactly `entries` (it reads nothing else)."""
    m = model.Model(
        manifest={"checks": list(entries)},
        entries=list(entries),
        by_context={},
        workflows=None,  # type: ignore[arg-type]  # check 2 reads the entries alone
        jobs=[],
        produced={},
        typed_entries=[],
    )
    return self_consistency._run(m)


def _nightly(guards: object) -> dict:
    entry = {"context": "heavy", "disposition": "nightly-gate", "producer": "ci.yml"}
    if guards is not None:
        entry["guards"] = guards
    return entry


class TestNightlyGateGuardsABlockingClass(unittest.TestCase):
    """A `nightly-gate` holds every merge while red, so it must guard a
    Security / Soundness / SEAL / Correctness invariant; a cost or drift
    report is `informational`."""

    def test_every_blocking_class_passes(self) -> None:
        for cls in self_consistency.BLOCKING_GUARD_CLASSES:
            for text in (cls, f"{cls} — the proof it carries"):
                with self.subTest(text=text):
                    self.assertEqual(_errors(_nightly(text)), [])

    def test_efficiency_guard_refused(self) -> None:
        errors = _errors(_nightly("Efficiency — the cache store stays under its cap"))
        self.assertTrue(any("'heavy': nightly-gate holds every merge" in e for e in errors), errors)

    def test_missing_guard_refused(self) -> None:
        errors = _errors(_nightly(None))
        self.assertTrue(any("'heavy': nightly-gate holds every merge" in e for e in errors), errors)

    def test_class_as_a_prefix_of_another_word_refused(self) -> None:
        for text in ("Securityish drift", "SEALed cache", "Correctnesses"):
            with self.subTest(text=text):
                self.assertTrue(_errors(_nightly(text)), text)

    def test_class_not_leading_refused(self) -> None:
        self.assertTrue(_errors(_nightly("Efficiency, not Security")))

    def test_lowercase_class_refused(self) -> None:
        self.assertTrue(_errors(_nightly("security — spelled lower")))

    def test_non_string_guard_refused(self) -> None:
        for guards in (["Security"], {"Security": 1}, 3, True):
            with self.subTest(guards=guards):
                self.assertTrue(_errors(_nightly(guards)), guards)

    def test_informational_report_with_a_note_passes(self) -> None:
        entry = {"context": "cache-budget", "disposition": "informational", "producer": "ci.yml", "owner": "ci",
                 "note": "Report-only."}
        self.assertEqual(_errors(entry), [])

    def test_informational_report_with_guards_refused(self) -> None:
        entry = {"context": "cache-budget", "disposition": "informational", "producer": "ci.yml", "owner": "ci",
                 "guards": "Efficiency"}
        self.assertTrue(any("but is informational" in e for e in _errors(entry)))

    def test_live_manifest_nightly_gates_guard_a_blocking_class(self) -> None:
        entries = model.load_manifest()["checks"]
        nightly = [e for e in entries if isinstance(e, dict) and e.get("disposition") == "nightly-gate"]
        self.assertTrue(nightly)
        self.assertEqual([e for e in _errors(*nightly) if "nightly-gate holds every merge" in e], [])

    def test_cost_and_drift_reports_are_informational(self) -> None:
        by_context = {e.get("context"): e for e in model.load_manifest()["checks"] if isinstance(e, dict)}
        for ctx in ("cache-budget", "ruleset-drift"):
            with self.subTest(ctx=ctx):
                self.assertEqual(by_context[ctx]["disposition"], "informational")


if __name__ == "__main__":
    unittest.main()
