#!/usr/bin/env python3
"""Refusal proofs for `generate_wiring.py`: every hand edit of a generated
piece of CI wiring fails `--check`, naming the file, the piece and the fix
command, byte for byte the same on every run; `--write` regenerates the
committed tree exactly and a second `--write` changes nothing; every input
the generator cannot read is refused with nothing written (PRINCIPLES.md
"Prove the refusals").

Each case runs on a scratch copy of the live `.github` inputs, so the
committed tree is never touched. A YAML text is parsed once per test run:
`generate_wiring`'s parser is memoised on the exact text and hands each call
its own deep copy, so a case still reads every byte of every file it edits.

Pure stdlib `unittest` plus the module's own imports, no network.
"""

from __future__ import annotations

import contextlib
import copy
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import generate_wiring as gw  # noqa: E402

LIVE = gw.GITHUB_ROOT
CI = os.path.join("workflows", "ci.yml")
PLAYGROUND = os.path.join("workflows", "playground.yml")
MANIFEST = os.path.join(*gw.MANIFEST)
REQUIRED_SET = os.path.join(*gw.REQUIRED_SET)
FIX = "regenerate it: python3 .github/ci/generate_wiring.py --write"
LOADED = "does not load as its generated text (a key outside the markers joins it)"

_PARSE = gw._parse_yaml
_PARSED: dict[str, object] = {}


def _parse_once(text: str, path: str) -> object:
    """`gw._parse_yaml`, memoised on the exact text: every workflow is
    parsed strictly once per run, not once per case. A refusal is never
    memoised, so it is raised afresh on every call."""
    if text not in _PARSED:
        _PARSED[text] = _PARSE(text, path)
    return copy.deepcopy(_PARSED[text])


gw._parse_yaml = _parse_once


class _Scratch(unittest.TestCase):
    """A scratch copy of every input the generator reads."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for rel in (gw.MANIFEST, gw.DETERMINISTIC_CHECKS, gw.TEST_CLAIMS, gw.REQUIRED_SET):
            os.makedirs(os.path.join(self.root, rel[0]), exist_ok=True)
            shutil.copyfile(os.path.join(LIVE, *rel), os.path.join(self.root, *rel))
        shutil.copytree(os.path.join(LIVE, gw.WORKFLOWS), os.path.join(self.root, gw.WORKFLOWS))
        self.original = self.snapshot()

    def snapshot(self) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for base, _dirs, files in os.walk(self.root):
            for name in files:
                path = os.path.join(base, name)
                with open(path, "rb") as f:
                    out[os.path.relpath(path, self.root)] = f.read()
        return out

    def read(self, rel: str) -> str:
        with open(os.path.join(self.root, rel), encoding="utf-8") as f:
            return f.read()

    def edit(self, rel: str, old: str, new: str) -> None:
        text = self.read(rel)
        self.assertEqual(text.count(old), 1, old)
        with open(os.path.join(self.root, rel), "w", encoding="utf-8") as f:
            f.write(text.replace(old, new))

    def run_main(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = gw.main(list(argv), self.root)
        return rc, out.getvalue(), err.getvalue()

    def assertDrift(self, *lines: str) -> None:
        """`--check` fails naming exactly `lines`, identically twice, and
        `--write` restores the committed tree byte for byte."""
        first = self.run_main("--check")
        self.assertEqual(first, self.run_main("--check"), "the --check output is not byte-stable")
        self.assertEqual(first[0], 1)
        self.assertEqual(first[2], "".join(f"{line}; {FIX}\n" for line in lines))
        self.assertEqual(self.run_main("--write")[0], 0)
        self.assertEqual(self.snapshot(), self.original)
        self.assertEqual(self.run_main("--check")[0], 0)

    def assertRefused(self, needle: str) -> None:
        """Both modes refuse, naming `needle`, and nothing is written."""
        before = self.snapshot()
        for mode in ("--check", "--write"):
            rc, out, err = self.run_main(mode)
            self.assertEqual((rc, out), (1, ""), mode)
            self.assertTrue(err.startswith("generate_wiring: ") and err.endswith("; refused\n"), err)
            self.assertIn(needle, err)
        self.assertEqual(self.snapshot(), before)


class TestCommittedTree(_Scratch):
    def test_live_tree_is_generated(self) -> None:
        self.assertEqual([(u.path, u.where) for u in gw.plan().drift()], [])

    def test_write_is_idempotent(self) -> None:
        rc, out, _ = self.run_main("--write")
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("generate_wiring: wrote 0 file(s); "), out)
        self.assertEqual(self.snapshot(), self.original)

    def test_check_is_the_default(self) -> None:
        self.assertEqual(self.run_main()[0], 0)

    def test_every_kind_of_unit_is_generated(self) -> None:
        wheres = {u.where for u in gw.plan(self.root).units}
        for want in ("region 'test-watchers'", "region 'cheap-red-needs'", "region 'verdict seal-slice'",
                     "region 'verdict linux-x64'", "the required set"):
            self.assertIn(want, wheres)
        self.assertTrue(any(w.endswith("(wasm test count)") for w in wheres), wheres)


class TestHandEditsDrift(_Scratch):
    W = ".github/workflows/ci.yml: region 'test-watchers' differs from its generated text"

    def test_hand_edited_watcher_job(self) -> None:
        self.edit(CI, "  cancel-on-test-red-e2e:\n    runs-on: ubuntu-latest\n",
                  "  cancel-on-test-red-e2e:\n    runs-on: ubuntu-24.04\n")
        self.assertDrift(self.W)

    def test_hand_edited_producer_name(self) -> None:
        self.edit(CI, "          PRODUCER: 'seal-modset (vendored emit model)'\n", "          PRODUCER: 'seal-modset'\n")
        self.assertDrift(self.W)

    def test_renamed_producer_regenerates_its_watcher(self) -> None:
        self.edit(CI, "    name: seal-modset (vendored emit model)\n", "    name: seal-modset (vendored)\n")
        self.assertEqual(self.run_main("--check")[2], f"{self.W}; {FIX}\n")
        self.assertEqual(self.run_main("--write")[0], 0)
        self.assertIn("          PRODUCER: 'seal-modset (vendored)'\n", self.read(CI))
        self.assertEqual(self.run_main("--check")[0], 0)

    def test_hand_edited_aggregator_needs(self) -> None:
        self.edit(CI, "    needs: [changes, test-prep, e2e, seal-slice-cover]\n",
                  "    needs: [changes, test-prep, e2e]\n")
        self.assertDrift(".github/workflows/ci.yml: region 'verdict seal-slice' differs from its generated text")

    def test_hand_edited_aggregator_results(self) -> None:
        self.edit(CI, "            seal-slice-cover=${{ needs.seal-slice-cover.result }}\n", "")
        self.assertDrift(".github/workflows/ci.yml: region 'verdict seal-slice' differs from its generated text")

    def test_hand_edited_wasm_count(self) -> None:
        text = self.read(PLAYGROUND)
        line = text[: text.index("wasm_test_count.py 8\n")].count("\n") + 1
        self.edit(PLAYGROUND, "wasm_test_count.py 8\n", "wasm_test_count.py 9\n")
        self.assertDrift(f".github/workflows/playground.yml: line {line} (wasm test count) differs from its generated text")

    def test_hand_edited_cheap_red_need(self) -> None:
        self.edit(CI, "      - quick-check\n      - artifact-guard\n", "      - artifact-guard\n")
        self.assertDrift(".github/workflows/ci.yml: region 'cheap-red-needs' differs from its generated text")

    def test_hand_edited_verdict_name_feeds_no_cheap_red_context(self) -> None:
        """A verdict's `name:` edited inside its region to a cheap-red
        context is drift of that region; the cheap-red `needs:` still reads
        the context's one job outside every region."""
        self.edit(CI, "  seal-slice:\n    name: seal-slice\n", "  seal-slice:\n    name: quick-check\n")
        self.assertDrift(".github/workflows/ci.yml: region 'verdict seal-slice' differs from its generated text")

    def test_generated_job_context_is_read_from_its_generated_text(self) -> None:
        """The cheap-red map reads a generated job's context from the text
        the run writes for it, never from a second spelling of that rule: a
        verdict generated under a cheap-red context's name makes that
        context two jobs', refused."""
        verdict_job = gw.verdict_job

        def renamed(v: gw.Verdict, *a: object) -> str:
            text = verdict_job(v, *a)  # type: ignore[arg-type]
            if v.job != "seal-slice":
                return text
            return text.replace(f"    name: {gw.yaml_scalar(v.context)}\n", "    name: quick-check\n", 1)

        with mock.patch.object(gw, "verdict_job", renamed):
            self.assertRefused("check context 'quick-check' is the context of 2 non-matrix jobs, not one")

    def test_hand_edited_required_set(self) -> None:
        self.edit(REQUIRED_SET, '"context": "fmt"', '"context": "fmt-renamed"')
        self.assertDrift(".github/ci/required-set.json: the required set differs from its generated text")

    def test_missing_required_set(self) -> None:
        os.remove(os.path.join(self.root, REQUIRED_SET))
        self.assertDrift(".github/ci/required-set.json: the required set differs from its generated text")

    def test_manifest_edit_reaches_the_aggregator(self) -> None:
        self.edit(MANIFEST, "    aggregates: [test-prep, e2e, seal-slice-cover]\n",
                  "    aggregates: [test-prep, seal-slice-cover, e2e]\n")
        self.assertEqual(
            self.run_main("--check")[2],
            f".github/workflows/ci.yml: region 'verdict seal-slice' differs from its generated text; {FIX}\n",
        )
        self.assertEqual(self.run_main("--write")[0], 0)
        self.assertIn("    needs: [changes, test-prep, seal-slice-cover, e2e]\n", self.read(CI))


class TestKeysOutsideTheMarkers(_Scratch):
    """A key written beside a region joins what the region generates, as
    YAML loads the file; the region's own text never shows it. `--check`
    names it and `--write`, which cannot move it, refuses with nothing
    written."""

    def assertStuck(self, where: str) -> None:
        line = f".github/workflows/ci.yml: {where} {LOADED}; move that key out of it or into its source\n"
        self.assertEqual(self.run_main("--check")[1:], ("", line))
        self.assertEqual(self.run_main("--check")[0], 1)
        before = self.snapshot()
        self.assertEqual(self.run_main("--write"), (1, "", line.replace("\n", "; refused, nothing written\n")))
        self.assertEqual(self.snapshot(), before)

    def test_key_below_a_verdict(self) -> None:
        end = "  # <<< generated: verdict seal-slice\n"
        self.edit(CI, end, end + "    continue-on-error: true\n")
        self.assertStuck("job 'seal-slice' of region 'verdict seal-slice'")

    def test_step_below_a_verdict(self) -> None:
        end = "  # <<< generated: verdict seal-slice\n"
        self.edit(CI, end, end + "      - run: exit 0\n")
        self.assertStuck("job 'seal-slice' of region 'verdict seal-slice'")

    def test_key_below_the_watchers(self) -> None:
        end = "  # <<< generated: test-watchers\n"
        self.edit(CI, end, end + "    continue-on-error: true\n")
        text = self.read(CI)
        last = text[: text.index(end)].rsplit("\n  cancel-on-test-red-", 1)[1].split(":", 1)[0]
        self.assertStuck(f"job 'cancel-on-test-red-{last}' of region 'test-watchers'")

    def test_need_beside_the_cheap_red_region(self) -> None:
        for begin, end in ((True, False), (False, True)):
            with self.subTest(before=begin):
                self.setUp()
                if begin:
                    mark = "      # >>> generated: cheap-red-needs (python3 .github/ci/generate_wiring.py --write)\n"
                    self.edit(CI, mark, "      - changes\n" + mark)
                else:
                    mark = "      # <<< generated: cheap-red-needs\n"
                    self.edit(CI, mark, mark + "      - changes\n")
                self.assertStuck("`cancel-on-cheap-red` `needs:` of region 'cheap-red-needs'")


class TestRefusals(_Scratch):
    BEGIN = "  # >>> generated: test-watchers (python3 .github/ci/generate_wiring.py --write)\n"
    END = "  # <<< generated: test-watchers\n"

    def test_missing_marker(self) -> None:
        self.edit(CI, self.BEGIN, "")
        self.edit(CI, self.END, "")
        self.assertRefused("generated region 'test-watchers' is not marked")

    def test_unknown_label(self) -> None:
        extra = self.BEGIN.replace("test-watchers", "test-watcher") + self.END.replace("test-watchers", "test-watcher")
        self.edit(CI, self.END, self.END + extra)
        self.assertRefused("region 'test-watcher' has no source to generate it from")

    def test_unclosed_marker(self) -> None:
        self.edit(CI, self.END, "")
        self.assertRefused("region 'test-watchers' is never closed")

    def test_nested_marker(self) -> None:
        begin = self.BEGIN.replace("test-watchers", "verdict seal-slice")
        self.edit(CI, begin, begin + self.BEGIN)
        self.assertRefused("region 'test-watchers' opens inside region 'verdict seal-slice'")

    def test_duplicate_marker(self) -> None:
        self.edit(CI, self.END, self.END + self.BEGIN + self.END)
        self.assertRefused("region 'test-watchers' is marked twice")

    def test_misspelt_marker(self) -> None:
        self.edit(CI, self.BEGIN, self.BEGIN.replace(" --write)", ")"))
        self.assertRefused("a generated-region marker is not")

    def test_misindented_marker(self) -> None:
        self.edit(CI, self.BEGIN, " " + self.BEGIN)
        self.edit(CI, self.END, " " + self.END)
        self.assertRefused("region 'test-watchers' must be indented 2 spaces")

    def test_count_line_naming_no_cell(self) -> None:
        self.edit(PLAYGROUND, "--test nesting_ceiling |", "--test no_such_test |")
        self.assertRefused("which no cell of ci/test-claims.yml lists")

    def test_malformed_count_line(self) -> None:
        self.edit(PLAYGROUND, "wasm_test_count.py 8\n", "wasm_test_count.py eight\n")
        self.assertRefused("a count line is not")

    def test_aggregated_jobs_in_two_phases(self) -> None:
        self.edit(MANIFEST, "    aggregates: [test-prep, e2e, seal-slice-cover]\n",
                  "    aggregates: [test-prep, e2e, seal-slice-cover, fmt]\n")
        self.assertRefused("aggregated job 'fmt' `if:` is not exactly")

    def test_entry_job_repeating_the_context(self) -> None:
        self.edit(MANIFEST, "  - context: seal-slice\n", "  - context: seal-slice\n    job: seal-slice\n")
        self.assertRefused("`job:` repeats the context")

    def test_entry_job_not_a_job_id(self) -> None:
        self.edit(MANIFEST, "    job: linux-x64\n", "    job: \"linux-x64 (sandbox)\"\n")
        self.assertRefused("is not a job id")

    def test_entry_job_without_aggregates(self) -> None:
        self.edit(MANIFEST, "checks:\n", "checks:\n  - context: lone\n    disposition: informational\n    owner: x\n    job: lone-job\n")
        self.assertRefused("sets `job:` but aggregates nothing")

    def test_unnamed_external_app(self) -> None:
        self.edit(MANIFEST, "checks:\n", "checks:\n  - context: ext\n    disposition: gate-external\n")
        self.assertRefused("ext")

    def test_unknown_test_watcher_producer(self) -> None:
        path = os.path.join(self.root, *gw.DETERMINISTIC_CHECKS)
        self.edit(os.path.relpath(path, self.root), '"test_watchers": [\n', '"test_watchers": [\n    "no-such-job",\n')
        self.assertRefused("test_watchers names 'no-such-job'")


if __name__ == "__main__":
    unittest.main()
