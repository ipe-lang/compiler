#!/usr/bin/env python3
"""Refusal proofs for the filter-liveness half of `tools/scripts/e2e-shard-cover.py`,
and for its one-archive-identity proof (digest check, extract-once, the
`ARCHIVE_ARGS` import from `e2e_shard.py`).

The cover lists the archive once per `.config/nextest.toml` override filter
and per shard group, and must refuse a filter that selects nothing (it names
a binary, module or test that moved), a `PLATFORM_ONLY` entry that no override
carries or that the archive does hold, a shard group that selects nothing,
and an override table it cannot read. Each refusal gets its own test, per
PRINCIPLES.md "Prove the refusals"; the partition half is proved in
`test_e2e_shard.py`. It must also refuse a digest that does not match the
downloaded archive and a non-empty extract directory, and never restate
`e2e_shard.py`'s `ARCHIVE_ARGS` into a local copy. Pure stdlib `unittest`.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

_spec = importlib.util.spec_from_file_location("e2e_shard_cover_r6", os.path.join(REPO, "tools", "scripts", "e2e-shard-cover.py"))
assert _spec is not None and _spec.loader is not None
ec = importlib.util.module_from_spec(_spec)
sys.modules["e2e_shard_cover_r6"] = ec
_spec.loader.exec_module(ec)

JUNCTION = next(iter(ec.PLATFORM_ONLY))
CONFIG = f"""
[profile.ci]
slow-timeout = "60s"

[[profile.ci.overrides]]
filter = 'binary(a)'
test-group = 'g'

[[profile.default.overrides]]
filter = "binary(a) & test(=m::t)"

[[profile.ci.overrides]]
filter = '{JUNCTION}'
test-group = 'windows-junction'

[test-groups]
g = {{ max-threads = 1 }}
"""


class OverrideFilters(unittest.TestCase):
    def test_reads_every_override_filter_in_order(self) -> None:
        self.assertEqual(ec.override_filters(CONFIG), ["binary(a)", "binary(a) & test(=m::t)", JUNCTION])

    def test_the_live_config_reads(self) -> None:
        with open(os.path.join(REPO, ".config", "nextest.toml"), encoding="utf-8") as handle:
            filters = ec.override_filters(handle.read())
        self.assertTrue(ec.PLATFORM_ONLY <= set(filters))

    def test_an_unreadable_or_missing_filter_is_refused(self) -> None:
        for text in (
            "[[profile.ci.overrides]]\nfilter = '''binary(a)'''\n",
            "[[profile.ci.overrides]]\nfilter = \"binary(\\\"a\\\")\"\n",
            "[[profile.ci.overrides]]\nfilter = binary(a)\n",
            "[[profile.ci.overrides]]\ntest-group = 'g'\n",
            "[[profile.ci.overrides]]\nfilter = 'binary(a)'\nfilter = 'binary(b)'\n",
            "[[profile.ci.overrides]]\ntest-group = 'g'\n[[profile.ci.overrides]]\nfilter = 'binary(a)'\n",
            "[profile.ci]\nslow-timeout = '60s'\n",
        ):
            with self.subTest(text), self.assertRaises(ec.CoverError):
                ec.override_filters(text)


class FilterLiveness(unittest.TestCase):
    def test_live_filters_pass(self) -> None:
        self.assertEqual(ec.filter_errors({"binary(a)": 3, JUNCTION: 0}), [])

    def test_a_zero_match_override_is_refused(self) -> None:
        errors = ec.filter_errors({"binary(a)": 3, "binary(gone)": 0, JUNCTION: 0})
        self.assertEqual(len(errors), 1)
        self.assertIn("binary(gone)", errors[0])

    def test_a_stale_platform_only_entry_is_refused(self) -> None:
        errors = ec.filter_errors({"binary(a)": 3})
        self.assertEqual(len(errors), 1)
        self.assertIn("drop the stale entry", errors[0])

    def test_a_platform_only_filter_the_archive_holds_is_refused(self) -> None:
        errors = ec.filter_errors({"binary(a)": 3, JUNCTION: 2})
        self.assertEqual(len(errors), 1)
        self.assertIn("drop it from PLATFORM_ONLY", errors[0])


class GroupLiveness(unittest.TestCase):
    PLAN = {1: ("binary(a)", "count:1/1"), 2: ("all()", "count:1/2"), 3: ("all()", "count:2/2")}

    def test_every_group_selecting_a_test_passes(self) -> None:
        self.assertEqual(ec.group_errors(self.PLAN, {1: ["a x"], 2: [], 3: ["b y"]}), [])

    def test_a_group_selecting_nothing_is_refused(self) -> None:
        errors = ec.group_errors(self.PLAN, {1: [], 2: ["b y"], 3: []})
        self.assertEqual(len(errors), 1)
        self.assertIn("binary(a)", errors[0])


class Cover(unittest.TestCase):
    """`cover` end to end over a stubbed archive listing."""

    LISTINGS = {
        (): ["b x", "a y", "a z"],
        ("-E", "binary(a)", "--partition", "count:1/1"): ["a y", "a z"],
        ("-E", "not binary(a)", "--partition", "count:1/1"): ["b x"],
        ("-E", "binary(a)"): ["a y", "a z"],
        ("-E", "binary(a) & test(=m::t)"): ["a y"],
        ("-E", JUNCTION): [],
    }
    PLAN = json.dumps({"1": {"filter": "binary(a)", "partition": "count:1/1"}, "2": {"filter": "not binary(a)", "partition": "count:1/1"}})

    def run_cover(self, listings: dict[tuple[str, ...], list[str]]) -> tuple[int, str, str]:
        old_list, old_config, old_digest, old_extract, cwd = ec._list, ec.NEXTEST_CONFIG, ec.verify_digest, ec.extract_once, os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "nextest.toml")
            with open(config, "w", encoding="utf-8") as handle:
                handle.write(CONFIG)
            ec._list = lambda extra: listings[tuple(extra)]
            ec.NEXTEST_CONFIG = config
            # `cover` proves the partition over the stubbed `_list` above; the
            # archive identity (digest + extract-once) is proved by its own
            # tests below, not re-exercised here.
            ec.verify_digest = lambda: None
            ec.extract_once = lambda: None
            os.chdir(tmp)
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    code = ec.cover(self.PLAN)
                with open(ec.TEST_IDS_FILE, encoding="utf-8") as handle:
                    ids = handle.read()
            finally:
                ec._list, ec.NEXTEST_CONFIG, ec.verify_digest, ec.extract_once = old_list, old_config, old_digest, old_extract
                os.chdir(cwd)
        return code, ids, err.getvalue()

    def test_a_live_tree_passes_and_writes_the_sorted_ids(self) -> None:
        code, ids, err = self.run_cover(self.LISTINGS)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(ids, "a y\na z\nb x\n")

    def test_a_dead_override_fails_the_cover(self) -> None:
        listings = {**self.LISTINGS, ("-E", "binary(a) & test(=m::t)"): []}
        code, _, err = self.run_cover(listings)
        self.assertEqual(code, 1)
        self.assertIn("test(=m::t)", err)


class ArchiveDigest(unittest.TestCase):
    """The one-archive-identity proof: a run's digest must match what was uploaded."""

    def test_a_matching_digest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "a.tar.zst")
            with open(archive, "wb") as handle:
                handle.write(b"archive bytes")
            digest_path = os.path.join(tmp, "a.tar.zst.sha256")
            with open(digest_path, "w", encoding="utf-8") as handle:
                handle.write(f"{ec.archive_digest(archive)}  a.tar.zst\n")
            ec.verify_digest(digest_path, archive)  # raises on failure

    def test_a_mismatched_digest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "a.tar.zst")
            with open(archive, "wb") as handle:
                handle.write(b"archive bytes")
            digest_path = os.path.join(tmp, "a.tar.zst.sha256")
            with open(digest_path, "w", encoding="utf-8") as handle:
                handle.write("0" * 64 + "  a.tar.zst\n")
            with self.assertRaises(ec.CoverError) as ctx:
                ec.verify_digest(digest_path, archive)
            self.assertIn("sha256", str(ctx.exception))

    def test_an_unreadable_digest_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ec.CoverError):
                ec.verify_digest(os.path.join(tmp, "missing.sha256"), os.path.join(tmp, "a.tar.zst"))

    def test_a_malformed_digest_line_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest_path = os.path.join(tmp, "a.tar.zst.sha256")
            with open(digest_path, "w", encoding="utf-8") as handle:
                handle.write("not-a-digest\n")
            with self.assertRaises(ec.CoverError):
                ec.verify_digest(digest_path, os.path.join(tmp, "a.tar.zst"))


class ExtractOnce(unittest.TestCase):
    """The extract-once step must refuse a target directory that is not already empty."""

    def test_a_non_empty_extract_dir_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as runner_temp:
            target = os.path.join(runner_temp, "nextest-x")
            os.makedirs(target)
            with open(os.path.join(target, "stale"), "w", encoding="utf-8") as handle:
                handle.write("leftover")
            old_env = os.environ.get("RUNNER_TEMP")
            os.environ["RUNNER_TEMP"] = runner_temp
            try:
                with self.assertRaises(ec.CoverError) as ctx:
                    ec.extract_once("$RUNNER_TEMP/nextest-x", os.path.join(runner_temp, "missing.tar.zst"))
            finally:
                if old_env is None:
                    os.environ.pop("RUNNER_TEMP", None)
                else:
                    os.environ["RUNNER_TEMP"] = old_env
            self.assertIn("not empty", str(ctx.exception))


class ExtractTarget(unittest.TestCase):
    """The emptiness check must judge the directory the shell extracts into:
    an unset or relative `RUNNER_TEMP` is refused, never replaced by a guess."""

    def _with_runner_temp(self, value: str | None) -> Exception:
        old_env = os.environ.get("RUNNER_TEMP")
        if value is None:
            os.environ.pop("RUNNER_TEMP", None)
        else:
            os.environ["RUNNER_TEMP"] = value
        old_run = ec.subprocess.run
        ran: list[object] = []
        # A run the refusal must pre-empt: were it reached, the extraction
        # would "succeed" into a directory the emptiness check never judged.
        ec.subprocess.run = lambda cmd, **kw: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")
        try:
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ec.CoverError) as ctx:
                ec.extract_once("$RUNNER_TEMP/nextest-x", os.path.join(tmp, "missing.tar.zst"))
        finally:
            ec.subprocess.run = old_run
            if old_env is None:
                os.environ.pop("RUNNER_TEMP", None)
            else:
                os.environ["RUNNER_TEMP"] = old_env
        self.assertEqual(ran, [], "the extraction ran before the refusal")
        return ctx.exception

    def test_an_unset_runner_temp_is_refused(self) -> None:
        self.assertIn("not an absolute directory", str(self._with_runner_temp(None)))

    def test_an_empty_runner_temp_is_refused(self) -> None:
        self.assertIn("not an absolute directory", str(self._with_runner_temp("")))

    def test_a_relative_runner_temp_is_refused(self) -> None:
        self.assertIn("not an absolute directory", str(self._with_runner_temp("rel/tmp")))


class ArchiveArgsIdentity(unittest.TestCase):
    """8ap2: the cover's listing argument vector must be the object `e2e_shard` owns,
    read live by `_list`, never a value restated into a local copy."""

    def test_no_restated_archive_args_constant(self) -> None:
        self.assertFalse(hasattr(ec, "ARCHIVE_ARGS"))

    def test_list_reads_e2e_shard_archive_args_by_identity(self) -> None:
        sentinel = ("--this-exact-tuple-object",)
        old_args, old_run = ec.e2e_shard.ARCHIVE_ARGS, ec.subprocess.run
        captured: dict[str, str] = {}

        def fake_run(cmd, **kwargs):  # noqa: ANN001, ANN003
            captured["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 0, stdout='{"rust-suites": {}}', stderr="")

        ec.e2e_shard.ARCHIVE_ARGS = sentinel
        ec.subprocess.run = fake_run
        try:
            ec._list([])
        finally:
            ec.e2e_shard.ARCHIVE_ARGS, ec.subprocess.run = old_args, old_run
        self.assertIn("--this-exact-tuple-object", captured["cmd"])


if __name__ == "__main__":
    unittest.main()
