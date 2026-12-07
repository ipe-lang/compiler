#!/usr/bin/env python3
"""Tests for `cache_budget`: the listing must be read in full, every entry
gets one verdict from the tree's declarations, the live total must stay under
budget, one rust-cache key family (job prefix + lock_hash) must carry one
env_hash, and every rust-cache step's `prefix-key` must name the composition
of its committed `env_hash` inputs — each a fail-CLOSED refusal (the opposite
of `--prune`'s fail-open "delete nothing")."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cache_budget  # noqa: E402
from cache_budget import Entry, Refused, total_bytes  # noqa: E402

MAIN = "refs/heads/main"
GiB = 1024**3
# One byte over the budget, and a tenth of it.
OVER = cache_budget.BUDGET_BYTES + 1
SHARE = cache_budget.BUDGET_BYTES // 10
STAMP = "2026-12-06T13:19:17.066417Z"
T0 = cache_budget.parse_created(STAMP, "test")
# Every prefix-key the fixtures below save under, so `check` judges them all live.
EVERY = cache_budget.Declared(frozenset({"v0-rust", "v1-rust-aaaaaaaa", "v1-rust-bbbbbbbb"}))
# A live rust-cache key under the `v0-rust` default `site_tree` saves under.
K = "v0-rust-k-Linux-x64-ce837e4a-9e22855b"


def at(stamp: str) -> cache_budget.Created:
    return cache_budget.parse_created(stamp, "test")


def page(*entries: tuple[int, str, str, int], total: int | None = None) -> str:
    caches = [{"id": i, "key": k, "ref": r, "size_in_bytes": s, "created_at": STAMP} for i, k, r, s in entries]
    return json.dumps({"total_count": len(caches) if total is None else total, "actions_caches": caches})


def line(eid: int, key: str, size: int, ref: str = MAIN) -> str:
    return page((eid, key, ref, size))


class TestKeyFamilies(unittest.TestCase):
    def test_one_env_hash_per_prefix_is_stable(self) -> None:
        entries = [
            Entry(1, "v0-rust-test-prep-Linux-x64-ce837e4a-9e22855b", MAIN, 1, T0),
            Entry(2, "v0-rust-test-prep-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1, T0),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})

    def test_two_env_hashes_for_one_lock_hash_is_unstable(self) -> None:
        # The live shape a stray runner-image toolchain produced: every
        # committed input (lock_hash 9e22855b) held still, the env_hash moved.
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1, T0),
            Entry(2, "v0-rust-e2e-Linux-x64-ce837e4a-9e22855b", MAIN, 1, T0),
        ]
        self.assertEqual(
            cache_budget.unstable_families(entries),
            {("v0-rust-e2e-Linux-x64", "9e22855b"): {"0a77d23d", "ce837e4a"}},
        )

    def test_a_pin_bump_is_two_families_not_a_drift(self) -> None:
        # A `rust-toolchain.toml` bump moves `rustc -vV` (env_hash) AND the
        # committed file (lock_hash): the old and new entries coexist until LRU
        # eviction and are two declared generations, never a red.
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1, T0),
            Entry(2, "v0-rust-e2e-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1, T0),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})
        self.assertIn("one env_hash per rust-cache key family", cache_budget.check(entries, EVERY, reserved=0))

    def test_different_job_prefixes_are_judged_apart(self) -> None:
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1, T0),
            Entry(2, "v0-rust-test-prep-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1, T0),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})

    def test_keys_outside_the_rust_cache_scheme_carry_no_family(self) -> None:
        entries = [Entry(1, "Linux-static-dlmalloc-" + "a" * 64, MAIN, 1, T0)]
        self.assertEqual(cache_budget.key_families(entries), {})


OLD = "v1-rust-aaaaaaaa-linux-arm64-tier2-Linux-arm64"
NEW = "v1-rust-bbbbbbbb-linux-arm64-tier2-Linux-arm64"


class TestCompositionTransition(unittest.TestCase):
    """A committed change to an `env_hash` input moves the composition digest
    in the prefix: a new family, never a second `env_hash` in the old one."""

    def test_declared_composition_change_is_two_families(self) -> None:
        # The live shape of a toolchain-action change: the old and new entries
        # share job and lock_hash, differ in env_hash, and coexist until LRU
        # eviction. Their prefixes name two compositions, so no family drifts.
        entries = [
            Entry(1, f"{OLD}-849359f8-364ed4c0", MAIN, 1, T0),
            Entry(2, f"{NEW}-c3f45a1c-364ed4c0", MAIN, 1, T0),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})
        self.assertIn("one env_hash per rust-cache key family", cache_budget.check(entries, EVERY, reserved=0))

    def test_legacy_key_beside_its_successor_is_two_families(self) -> None:
        entries = [
            Entry(1, "v0-rust-linux-arm64-tier2-Linux-arm64-849359f8-364ed4c0", MAIN, 1, T0),
            Entry(2, f"{NEW}-c3f45a1c-364ed4c0", MAIN, 1, T0),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})

    def test_same_composition_two_env_hashes_is_refused(self) -> None:
        # Every committed input held still (one composition, one lock_hash)
        # and env_hash moved: an undeclared input (a runner-image variable).
        entries = [
            Entry(1, f"{NEW}-849359f8-364ed4c0", MAIN, 1, T0),
            Entry(2, f"{NEW}-c3f45a1c-364ed4c0", MAIN, 1, T0),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {(NEW, "364ed4c0"): {"849359f8", "c3f45a1c"}})
        with self.assertRaises(Refused):
            cache_budget.check(entries, EVERY, reserved=0)

    def test_alternation_is_refused(self) -> None:
        # Two runner images alternating under one composition: A, then B, then
        # A again on another ref (a key is unique per ref, so a re-save of A
        # surfaces on a second ref). However ordered, one family holds two.
        entries = [
            Entry(1, f"{NEW}-0a77d23d-364ed4c0", MAIN, 1, T0),
            Entry(2, f"{NEW}-ce837e4a-364ed4c0", MAIN, 1, T0),
            Entry(3, f"{NEW}-0a77d23d-364ed4c0", "refs/heads/release", 1, T0),
        ]
        with self.assertRaises(Refused):
            cache_budget.check(entries, EVERY, reserved=0)

    def test_rust_scheme_off_shape_under_declared_prefix_is_undecided(self) -> None:
        for key in (
            "v1-rust-bbbbbbbb-e2e-Linux-x64-849359f8",  # no lock_hash
            "v1-rust-bbbbbbbb-e2e-Linux-x64-849359f8-364ed4cZ",  # a lock_hash that is not hex
        ):
            with self.subTest(key=key):
                (verdict,) = cache_budget.classify([Entry(1, key, MAIN, 1, T0)], EVERY).values()
                self.assertIsInstance(verdict, cache_budget.Undecided)
                with self.assertRaisesRegex(Refused, "do not decide"):
                    cache_budget.check([Entry(1, key, MAIN, 1, T0)], EVERY, reserved=0)

    def test_rust_scheme_off_shape_under_undeclared_prefix_is_unreachable(self) -> None:
        for key in (
            "v1-rust-linux-arm64-tier2-Linux-arm64-849359f8-364ed4c0",  # no composition digest
            "v2-rust-bbbbbbbb-e2e-Linux-x64-849359f8-364ed4c0",  # a scheme no step saves under
        ):
            with self.subTest(key=key):
                verdicts = cache_budget.classify([Entry(1, key, MAIN, OVER, T0)], EVERY)
                self.assertEqual(verdicts, {1: cache_budget.Unreachable(cache_budget.Reason.UNDECLARED_PREFIX)})
                cache_budget.check([Entry(1, key, MAIN, OVER, T0)], EVERY, reserved=0)  # does not raise


class TestCheck(unittest.TestCase):
    def test_under_budget_one_family_passes(self) -> None:
        entries = [Entry(1, "v0-rust-test-prep-Linux-x64-ce837e4a-9e22855b", MAIN, 5 * GiB, T0)]
        self.assertIn("one env_hash per rust-cache key family", cache_budget.check(entries, EVERY, reserved=0))

    def test_over_budget_is_refused(self) -> None:
        entries = [Entry(1, K, MAIN, OVER, T0)]
        with self.assertRaises(Refused):
            cache_budget.check(entries, EVERY, reserved=0)

    def test_the_budget_is_githubs_decimal_10_gb(self) -> None:
        # GitHub documents the cap as 10 GB; a GiB reading would certify a
        # store GitHub is already evicting from, a 9 GiB one refuse a legal one.
        cache_budget.check([Entry(1, K, MAIN, 10_000_000_000, T0)], EVERY, reserved=0)  # does not raise
        with self.assertRaises(Refused):
            cache_budget.check([Entry(1, K, MAIN, 10_000_000_001, T0)], EVERY, reserved=0)

    def test_exactly_at_budget_passes(self) -> None:
        entries = [Entry(1, K, MAIN, cache_budget.BUDGET_BYTES, T0)]
        cache_budget.check(entries, EVERY, reserved=0)  # does not raise

    def test_one_byte_over_budget_is_refused(self) -> None:
        entries = [Entry(1, K, MAIN, cache_budget.BUDGET_BYTES + 1, T0)]
        with self.assertRaises(Refused):
            cache_budget.check(entries, EVERY, reserved=0)

    def test_unstable_family_is_refused_even_under_budget(self) -> None:
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1, T0),
            Entry(2, "v0-rust-e2e-Linux-x64-ce837e4a-9e22855b", MAIN, 1, T0),
        ]
        with self.assertRaises(Refused):
            cache_budget.check(entries, EVERY, reserved=0)


PINNED = {"uses": "./.github/actions/rust-toolchain-pinned"}
CACHE = {"uses": "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0", "with": {"save-if": "x"}}


def wf(*steps: dict) -> dict[str, object]:
    return {"ci.yml": {"jobs": {"j": {"steps": list(steps)}}}}


class TestOracleReservation(unittest.TestCase):
    """The planned oracle-target cache is counted before it exists, and once
    a step saves it, by the listing alone."""

    ORACLE = cache_budget.ORACLE_RESERVED_BYTES
    SAVING_USES = (
        CACHE["uses"],
        "actions/cache@0000000000000000000000000000000000000000",
        "actions/cache/save@0000000000000000000000000000000000000000",
    )
    ROOM = cache_budget.BUDGET_BYTES - cache_budget.ORACLE_RESERVED_BYTES

    def test_live_plus_reservation_at_budget_passes(self) -> None:
        cache_budget.check([Entry(1, K, MAIN, self.ROOM, T0)], EVERY, reserved=self.ORACLE)  # does not raise

    def test_live_plus_reservation_one_byte_over_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, "reserved, over"):
            cache_budget.check([Entry(1, K, MAIN, self.ROOM + 1, T0)], EVERY, reserved=self.ORACLE)

    def test_negative_reservation_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, "negative"):
            cache_budget.check([Entry(1, K, MAIN, 1, T0)], EVERY, reserved=-1)

    def test_reserved_while_no_step_saves_the_oracle(self) -> None:
        self.assertEqual(cache_budget.oracle_reservation(*site_tree()), self.ORACLE)

    def test_released_once_a_step_saves_the_oracle(self) -> None:
        for uses in self.SAVING_USES:
            with self.subTest(uses=uses):
                workflows, actions = site_tree()
                step = {"uses": uses, "with": {"path": "${{ github.workspace }}/" + cache_budget.ORACLE_TARGET_DIR}}
                workflows["ci.yml"]["jobs"]["j"]["steps"].append(step)
                self.assertEqual(cache_budget.oracle_reservation(workflows, actions), 0)

    def test_a_restore_only_or_non_cache_step_keeps_the_reservation(self) -> None:
        for uses in ("actions/cache/restore@0000000000000000000000000000000000000000", "actions/upload-artifact@v7"):
            with self.subTest(uses=uses):
                workflows, actions = site_tree()
                step = {"uses": uses, "with": {"path": cache_budget.ORACLE_TARGET_DIR}}
                workflows["ci.yml"]["jobs"]["j"]["steps"].append(step)
                self.assertEqual(cache_budget.oracle_reservation(workflows, actions), self.ORACLE)

    def test_the_reserved_dir_is_the_one_the_e2e_shards_share(self) -> None:
        workflows, _ = cache_budget.load_tree(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        values = {
            str(env["IPE_ORACLE_SHARED_TARGET"])
            for job in workflows["ci.yml"]["jobs"].values()
            for env in [job.get("env") or {}, *((st.get("env") or {}) for st in job.get("steps", []))]
            if "IPE_ORACLE_SHARED_TARGET" in env
        }
        self.assertEqual(values, {"${{ github.workspace }}/" + cache_budget.ORACLE_TARGET_DIR})

    def test_the_real_tree_reserves_the_oracle(self) -> None:
        tree = cache_budget.load_tree(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        self.assertEqual(cache_budget.oracle_reservation(*tree), self.ORACLE)


class TestToolchainWiring(unittest.TestCase):
    def test_real_workflows_are_wired(self) -> None:
        import strict_yaml  # noqa: PLC0415

        wf_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "workflows")
        workflows = {}
        for name in sorted(os.listdir(wf_dir)):
            if name.endswith((".yml", ".yaml")):
                with open(os.path.join(wf_dir, name), encoding="utf-8") as fh:
                    workflows[name] = strict_yaml.safe_load(fh)
        self.assertIn("ci.yml", workflows)
        self.assertEqual(cache_budget.toolchain_wiring_errors(workflows), [])

    def test_pinned_then_cache_passes(self) -> None:
        self.assertEqual(cache_budget.toolchain_wiring_errors(wf(PINNED, CACHE)), [])
        release = {"uses": "./.github/actions/release-target-toolchain"}
        self.assertEqual(cache_budget.toolchain_wiring_errors(wf(release, CACHE)), [])

    def test_cache_without_a_pinned_toolchain_is_refused(self) -> None:
        errs = cache_budget.toolchain_wiring_errors(wf(CACHE))
        self.assertTrue(any("before any" in e for e in errs), errs)
        errs = cache_budget.toolchain_wiring_errors(wf(CACHE, PINNED))
        self.assertTrue(any("before any" in e for e in errs), errs)

    def test_a_floating_installer_before_the_cache_is_refused(self) -> None:
        for stray in (
            {"uses": "dtolnay/rust-toolchain@be39649afda95dbf70f87cce95f68b8d5797b296"},
            {"uses": "DTolnay/Rust-Toolchain@x"},
            {"run": "rustup toolchain install nightly --component rust-src"},
            {"run": "rustup default stable"},
        ):
            with self.subTest(stray=stray):
                for steps in ((stray, CACHE), (PINNED, stray, CACHE), (stray, PINNED, CACHE)):
                    errs = cache_budget.toolchain_wiring_errors(wf(*steps))
                    self.assertTrue(any("outside" in e for e in errs), errs)

    def test_an_installer_after_the_cache_is_not_hashed(self) -> None:
        stray = {"uses": "dtolnay/rust-toolchain@x"}
        self.assertEqual(cache_budget.toolchain_wiring_errors(wf(PINNED, CACHE, stray)), [])

    def test_malformed_jobs_are_refused(self) -> None:
        for bad in ({"ci.yml": {}}, {"ci.yml": {"jobs": {"j": {"steps": "x"}}}}, {"ci.yml": {"jobs": {"j": {"steps": ["x"]}}}}):
            with self.subTest(bad=bad):
                self.assertTrue(cache_budget.toolchain_wiring_errors(bad))


TOOLCHAIN = {"runs": {"using": "composite", "steps": [{"name": "Install", "uses": "dtolnay/rust-toolchain@x", "with": {"toolchain": "1.0"}}]}}


def site_tree(cache_with: dict | None = None, job_env: dict | None = None, runs_on: str = "ubuntu-latest") -> tuple[dict, dict]:
    step = {"uses": CACHE["uses"], "with": dict(cache_with if cache_with is not None else {"save-if": "x"})}
    job: dict = {"runs-on": runs_on, "steps": [PINNED, step]}
    if job_env is not None:
        job["env"] = job_env
    return {"ci.yml": {"jobs": {"j": job}}}, {"rust-toolchain-pinned": TOOLCHAIN}


def declared(workflows: dict, actions: dict) -> tuple[dict, dict]:
    """`workflows` with every rust-cache step's prefix-key set to its digest."""
    (site,) = cache_budget.cache_sites(workflows, actions)
    workflows["ci.yml"]["jobs"]["j"]["steps"][1]["with"]["prefix-key"] = cache_budget.expected_prefix_key(site)
    return workflows, actions


class TestPrefixKeyComposition(unittest.TestCase):
    """Every committed `env_hash` input is in the step's `prefix-key`."""

    @staticmethod
    def real_tree() -> tuple[dict, dict]:
        return cache_budget.load_tree(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

    def test_real_steps_declare_their_composition(self) -> None:
        workflows, actions = self.real_tree()
        self.assertGreater(len(cache_budget.cache_sites(workflows, actions)), 1)
        self.assertEqual(cache_budget.prefix_key_errors(workflows, actions), [])

    def test_declared_step_passes(self) -> None:
        self.assertEqual(cache_budget.prefix_key_errors(*declared(*site_tree())), [])

    def test_missing_prefix_key_is_refused(self) -> None:
        errs = cache_budget.prefix_key_errors(*site_tree())
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("prefix-key: v1-rust-", errs[0])

    def test_an_undeclared_composition_change_is_refused(self) -> None:
        # Each committed input of env_hash, changed while the literal holds
        # still, must be refused: the change would otherwise land as a second
        # env_hash inside the old family.
        workflows, actions = declared(*site_tree(job_env={"CARGO_TERM_COLOR": "always"}))
        stale = workflows["ci.yml"]["jobs"]["j"]["steps"][1]["with"]["prefix-key"]
        changes = {
            "hashed job env": lambda w, a: w["ci.yml"]["jobs"]["j"].__setitem__("env", {"CARGO_TERM_COLOR": "never"}),
            "hashed workflow env": lambda w, a: w["ci.yml"].__setitem__("env", {"RUSTFLAGS": "-Dwarnings"}),
            "hashed step env": lambda w, a: w["ci.yml"]["jobs"]["j"]["steps"][1].__setitem__("env", {"CC": "clang"}),
            "runner": lambda w, a: w["ci.yml"]["jobs"]["j"].__setitem__("runs-on", "ubuntu-24.04"),
            "matrix": lambda w, a: w["ci.yml"]["jobs"]["j"].__setitem__("strategy", {"matrix": {"os": ["a"]}}),
            "toolchain action": lambda w, a: a["rust-toolchain-pinned"]["runs"]["steps"].append({"run": "rustup toolchain uninstall stable"}),
            "rust-cache pin": lambda w, a: w["ci.yml"]["jobs"]["j"]["steps"][1].__setitem__("uses", "Swatinem/rust-cache@" + "e" * 40),
            "rust-cache env-vars input": lambda w, a: w["ci.yml"]["jobs"]["j"]["steps"][1]["with"].__setitem__("env-vars", "IPE"),
        }
        for what, change in changes.items():
            with self.subTest(what=what):
                import copy  # noqa: PLC0415

                w, a = copy.deepcopy(workflows), copy.deepcopy(actions)
                change(w, a)
                self.assertEqual(w["ci.yml"]["jobs"]["j"]["steps"][1]["with"]["prefix-key"], stale)
                errs = cache_budget.prefix_key_errors(w, a)
                self.assertEqual(len(errs), 1, errs)
                self.assertIn(repr(stale), errs[0])

    def test_inputs_env_hash_never_reads_keep_the_composition(self) -> None:
        import copy  # noqa: PLC0415

        workflows, actions = declared(*site_tree(job_env={"CARGO_TERM_COLOR": "always"}))
        for change in (
            lambda w, a: w["ci.yml"]["jobs"]["j"]["env"].__setitem__("GH_TOKEN", "x"),
            lambda w, a: a["rust-toolchain-pinned"]["runs"]["steps"][0].__setitem__("name", "Renamed"),
            lambda w, a: w["ci.yml"]["jobs"]["j"]["steps"].append({"run": "cargo build"}),
        ):
            w, a = copy.deepcopy(workflows), copy.deepcopy(actions)
            change(w, a)
            self.assertEqual(cache_budget.prefix_key_errors(w, a), [])

    def test_composite_cache_carries_its_callers(self) -> None:
        cache = {"uses": CACHE["uses"], "with": {"save-if": "x"}}
        actions = {
            "rust-toolchain-pinned": TOOLCHAIN,
            "rt": {"runs": {"using": "composite", "steps": [PINNED, cache]}},
        }
        workflows = {"ci.yml": {"jobs": {"j": {"runs-on": "a", "env": {"RUSTFLAGS": "1"}, "steps": [{"uses": "./.github/actions/rt"}]}}}}
        (site,) = cache_budget.cache_sites(workflows, actions)
        cache["with"]["prefix-key"] = cache_budget.expected_prefix_key(site)
        self.assertEqual(cache_budget.prefix_key_errors(workflows, actions), [])
        workflows["ci.yml"]["jobs"]["j"]["env"]["RUSTFLAGS"] = "2"
        self.assertEqual(len(cache_budget.prefix_key_errors(workflows, actions)), 1)

    def test_env_exported_before_the_cache_is_refused(self) -> None:
        # A variable a prior step writes to $GITHUB_ENV reaches env_hash without
        # any `env:` naming it, so the digest cannot carry it.
        for exporter, actions_extra in (
            ({"run": 'echo "RUSTFLAGS=-Dwarnings" >> "$GITHUB_ENV"'}, {}),
            ({"uses": "./.github/actions/exp"}, {"exp": {"runs": {"using": "composite", "steps": [{"run": "echo X >> $GITHUB_ENV"}]}}}),
        ):
            with self.subTest(exporter=exporter):
                workflows, actions = declared(*site_tree())
                workflows["ci.yml"]["jobs"]["j"]["steps"].insert(1, exporter)
                actions.update(actions_extra)
                errs = cache_budget.prefix_key_errors(workflows, actions)
                self.assertTrue(any("GITHUB_ENV" in e for e in errs), errs)

    def test_env_exported_inside_the_composite_is_refused(self) -> None:
        actions = {
            "rust-toolchain-pinned": TOOLCHAIN,
            "rt": {"runs": {"using": "composite", "steps": [PINNED, {"run": "echo CC=x >> $GITHUB_ENV"}, {"uses": CACHE["uses"], "with": {}}]}},
        }
        errs = cache_budget.prefix_key_errors({"ci.yml": {"jobs": {}}}, actions)
        self.assertTrue(any("GITHUB_ENV" in e for e in errs), errs)

    def test_composite_reached_from_a_composite_is_refused(self) -> None:
        actions = {
            "rust-toolchain-pinned": TOOLCHAIN,
            "rt": {"runs": {"using": "composite", "steps": [PINNED, {"uses": CACHE["uses"], "with": {}}]}},
            "outer": {"runs": {"using": "composite", "steps": [{"uses": "./.github/actions/rt"}]}},
        }
        errs = cache_budget.prefix_key_errors({"ci.yml": {"jobs": {}}}, actions)
        self.assertTrue(any("unmodelled" in e for e in errs), errs)

    def test_malformed_trees_are_refused(self) -> None:
        good_w, good_a = site_tree()
        for w, a in (
            ({"ci.yml": {}}, good_a),
            ({"ci.yml": {"jobs": {"j": {"steps": "x"}}}}, good_a),
            ({"ci.yml": {"jobs": {"j": {"env": ["x"], "steps": []}}}}, good_a),
            ({"ci.yml": {"jobs": {"j": {"strategy": "x", "steps": []}}}}, good_a),
            (good_w, {}),
        ):
            with self.subTest(w=w, a=a):
                self.assertTrue(cache_budget.prefix_key_errors(w, a))


class TestRefusals(unittest.TestCase):
    def test_malformed_listings_are_refused(self) -> None:
        for bad in (
            "not json",
            "[]",
            json.dumps({"actions_caches": []}),
            json.dumps({"total_count": 0, "actions_caches": [], "extra": 0}),
            json.dumps({"total_count": True, "actions_caches": []}),
            json.dumps({"total_count": -1, "actions_caches": []}),
            json.dumps({"total_count": 1, "actions_caches": {}}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": K, "ref": MAIN}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": K, "ref": MAIN, "size_in_bytes": 1, "x": 0}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": "1", "key": K, "ref": MAIN, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "", "ref": MAIN, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": K, "ref": None, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": K, "ref": MAIN, "size_in_bytes": -1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": K, "ref": MAIN, "size_in_bytes": True}]}),
            page((1, "a", MAIN, 1), total=2) + "\n" + page((1, "b", MAIN, 1), total=2),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": K, "ref": MAIN, "size_in_bytes": 1}]}),
            *(
                json.dumps({"total_count": 1, "actions_caches": [{"created_at": stamp, "id": 1, "key": K, "ref": MAIN, "size_in_bytes": 1}]})
                for stamp in (
                    None,
                    1765000000,
                    "",
                    "2026-12-06T13:19:17",
                    "2026-12-06T13:19:17+00:00",
                    "2026-12-06 13:19:17Z",
                    "2026-13-06T13:19:17Z",
                    "2026-02-30T13:19:17Z",
                    "2026-12-06T13:19:17.Z",
                    "2026-12-06T13:19:17.0123456789Z",
                    "2026-12-06T13:19:17Z\n",
                )
            ),
        ):
            with self.subTest(bad=bad), self.assertRaises(Refused):
                cache_budget.parse_listing(bad)

    def test_empty_listing_not_reaching_total_count_is_refused(self) -> None:
        # A page short of its total_count: a page was lost or the cache changed mid-read.
        with self.assertRaises(Refused):
            cache_budget.parse_listing(page((1, "a", MAIN, 1), total=2))
        # An empty page claiming a positive total_count.
        with self.assertRaises(Refused):
            cache_budget.parse_listing(page(total=1))

    def test_full_paged_listing_loads(self) -> None:
        text = page((1, "a", MAIN, 1), total=2) + "\n" + page((2, "b", MAIN, 1), total=2)
        self.assertEqual([e.id for e in cache_budget.parse_listing(text)], [1, 2])

    def test_genuinely_empty_listing_loads(self) -> None:
        self.assertEqual(cache_budget.parse_listing(""), [])
        self.assertEqual(cache_budget.parse_listing(page()), [])

    def test_listing_past_its_ceilings_is_refused(self) -> None:
        over = [(i, K, MAIN, 1) for i in range(1, cache_budget.MAX_ENTRIES + 2)]
        with self.assertRaises(Refused):
            cache_budget.parse_listing(page(*over))
        with self.assertRaises(Refused):
            cache_budget.parse_listing(" " * (cache_budget.MAX_LISTING_BYTES + 1))


SHA = "c" * 40


def write_tree(root: str, workflows: dict, actions: dict) -> None:
    """`workflows` and `actions` as a `.github` directory under `root` (JSON is YAML)."""
    os.makedirs(os.path.join(root, "workflows"))
    for name, doc in workflows.items():
        with open(os.path.join(root, "workflows", name), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
    for name, doc in actions.items():
        os.makedirs(os.path.join(root, "actions", name))
        with open(os.path.join(root, "actions", name, "action.yml"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)


class TestMain(unittest.TestCase):
    def setUp(self) -> None:
        self.replies: dict[str, str | Refused] = {}
        self.calls: list[list[str]] = []
        self._gh = cache_budget._gh
        self._dir = cache_budget.GITHUB_DIR

        def fake(args: list[str]) -> str:
            self.calls.append(args)
            path = next(a for a in args if a.startswith("repos/"))
            reply = self.replies[path.split("?")[0]]
            if isinstance(reply, Refused):
                raise reply
            return reply

        cache_budget._gh = fake
        # A tree whose one rust-cache step still saves under the v0 default,
        # so the v0 fixtures below are live footprint.
        self.tmp = tempfile.TemporaryDirectory()
        cache_budget.GITHUB_DIR = os.path.join(self.tmp.name, "github")
        write_tree(cache_budget.GITHUB_DIR, *site_tree())

    def tearDown(self) -> None:
        cache_budget._gh = self._gh
        cache_budget.GITHUB_DIR = self._dir
        self.tmp.cleanup()

    def test_an_unreadable_tree_exits_one_before_listing(self) -> None:
        os.remove(os.path.join(cache_budget.GITHUB_DIR, "workflows", "ci.yml"))
        self.assertEqual(cache_budget.main([], self.env()), 1)
        self.assertEqual(self.calls, [])

    def test_unreachable_entries_are_not_footprint(self) -> None:
        # The same store is over budget while a step saves under its prefix,
        # and not footprint once no step does (the v0 -> v1 switch).
        self.replies["repos/o/r/actions/caches"] = line(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", OVER)
        self.assertEqual(cache_budget.main([], self.env()), 1)
        shutil.rmtree(cache_budget.GITHUB_DIR)
        write_tree(cache_budget.GITHUB_DIR, *declared(*site_tree()))
        self.assertEqual(cache_budget.main([], self.env()), 0)

    def env(self, **over: str) -> dict[str, str]:
        base = {"REPO": "o/r"}
        base.update(over)
        return base

    def test_clean_listing_exits_zero(self) -> None:
        self.replies["repos/o/r/actions/caches"] = line(1, "v0-rust-test-prep-Linux-x64-ce837e4a-9e22855b", 1 * GiB)
        self.assertEqual(cache_budget.main([], self.env()), 0)
        listing_args = self.calls[-1]
        self.assertIn("--paginate", listing_args)
        self.assertIn("repos/o/r/actions/caches?per_page=100", listing_args)
        # Every ref, not filtered to main: the 10 GB cap is repository-wide.
        self.assertNotIn("ref=", listing_args[1])

    def test_reservation_counts_in_main(self) -> None:
        # Under the cap alone, over it once the oracle's room is reserved.
        room = cache_budget.BUDGET_BYTES - cache_budget.ORACLE_RESERVED_BYTES
        self.replies["repos/o/r/actions/caches"] = line(1, K, room + 1)
        self.assertEqual(cache_budget.main([], self.env()), 1)
        self.replies["repos/o/r/actions/caches"] = line(1, K, room)
        self.assertEqual(cache_budget.main([], self.env()), 0)

    def test_over_budget_exits_one(self) -> None:
        self.replies["repos/o/r/actions/caches"] = line(1, K, OVER)
        self.assertEqual(cache_budget.main([], self.env()), 1)

    def test_unstable_family_exits_one(self) -> None:
        self.replies["repos/o/r/actions/caches"] = page(
            (1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1),
            (2, "v0-rust-e2e-Linux-x64-ce837e4a-9e22855b", MAIN, 1),
        )
        self.assertEqual(cache_budget.main([], self.env()), 1)

    def test_unreadable_listing_exits_one_not_zero(self) -> None:
        # Fail CLOSED: a listing this script cannot prove is never treated as "under budget".
        for bad in ("garbage", Refused("gh api exited 1"), page((1, "a", MAIN, 1), total=2)):
            with self.subTest(bad=bad):
                self.replies["repos/o/r/actions/caches"] = bad
                self.assertEqual(cache_budget.main([], self.env()), 1)

    def test_malformed_repo_exits_one(self) -> None:
        self.assertEqual(cache_budget.main([], self.env(REPO="o/r; rm")), 1)
        self.assertEqual(len(self.calls), 0)

    def test_arguments_are_refused(self) -> None:
        self.assertEqual(cache_budget.main(["--help"], self.env()), 2)


V1 = "v1-rust-0123abcd"
V1_OLD = "v1-rust-feedbeef"


def entry(eid: int, key: str, stamp: str = STAMP, ref: str = MAIN, size: int = 1) -> Entry:
    return Entry(eid, key, ref, size, at(stamp))


class TestCreated(unittest.TestCase):
    def test_instants_order_exactly_whatever_the_fraction_width(self) -> None:
        self.assertLess(at("2026-12-06T13:19:17Z"), at("2026-12-06T13:19:17.5Z"))
        self.assertLess(at("2026-12-06T13:19:17.066417Z"), at("2026-12-06T13:19:17.0665Z"))
        self.assertEqual(at("2026-12-06T13:19:17.5Z"), at("2026-12-06T13:19:17.500000000Z"))
        self.assertLess(at("2026-12-06T13:19:17.999999999Z"), at("2026-12-06T13:19:18Z"))


def unreachable(entries: list[Entry], declared: cache_budget.Declared) -> list[int]:
    verdicts = cache_budget.classify(entries, declared)
    return [e.id for e in entries if isinstance(verdicts[e.id], cache_budget.Unreachable)]


class TestRustCacheVerdicts(unittest.TestCase):
    """A `main` rust-cache entry is unreachable exactly when no current step
    can restore it, and never when it is its family's newest lock generation."""

    def ids(self, entries: list[Entry], declared: set[str]) -> list[int]:
        return unreachable(entries, cache_budget.Declared(frozenset(declared)))

    def test_v0_entries_go_once_every_step_is_v1(self) -> None:
        entries = [
            entry(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0"),
            entry(2, f"{V1}-e2e-Linux-x64-30002078-364ed4c0"),
            entry(3, "Linux-cfree-" + "e" * 64),
        ]
        # The cfree key matches no template of this tree either.
        self.assertEqual(self.ids(entries, {V1}), [1, 3])

    def test_v0_entries_stay_while_a_step_still_saves_under_v0(self) -> None:
        entries = [entry(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0"), entry(2, f"{V1}-e2e-Linux-x64-30002078-364ed4c0")]
        self.assertEqual(self.ids(entries, {V1, cache_budget.LEGACY_PREFIX_KEY}), [])

    def test_a_superseded_composition_goes(self) -> None:
        entries = [entry(1, f"{V1_OLD}-e2e-Linux-x64-30002078-364ed4c0"), entry(2, f"{V1}-e2e-Linux-x64-30002078-364ed4c0")]
        self.assertEqual(self.ids(entries, {V1}), [1])

    def test_an_older_lock_generation_goes(self) -> None:
        entries = [
            entry(1, f"{V1}-e2e-Linux-x64-30002078-364ed4c0", "2026-12-06T13:00:00Z"),
            entry(2, f"{V1}-e2e-Linux-x64-30002078-9e22855b", "2026-12-05T13:00:00Z"),
            entry(3, f"{V1}-e2e-Linux-x64-0a77d23d-9e22855b", "2026-12-04T13:00:00Z"),
            entry(4, f"{V1}-clippy-Linux-x64-30002078-9e22855b", "2026-12-04T13:00:00Z"),
        ]
        # The newest e2e entry is lock 364ed4c0: both 9e22855b e2e entries go;
        # clippy is its own family and keeps its only generation.
        self.assertEqual(self.ids(entries, {V1}), [2, 3])

    def test_newest_is_by_created_at_not_by_id(self) -> None:
        entries = [
            entry(9, f"{V1}-e2e-Linux-x64-30002078-9e22855b", "2026-12-05T13:00:00Z"),
            entry(2, f"{V1}-e2e-Linux-x64-30002078-364ed4c0", "2026-12-05T13:00:00.5Z"),
        ]
        self.assertEqual(self.ids(entries, {V1}), [9])

    def test_the_newest_generation_keeps_every_env_hash_for_check(self) -> None:
        entries = [
            entry(1, f"{V1}-e2e-Linux-x64-0a77d23d-364ed4c0", "2026-12-06T13:00:00Z"),
            entry(2, f"{V1}-e2e-Linux-x64-ce837e4a-364ed4c0", "2026-12-06T12:00:00Z"),
            entry(3, f"{V1}-e2e-Linux-x64-ce837e4a-9e22855b", "2026-12-05T12:00:00Z"),
        ]
        self.assertEqual(self.ids(entries, {V1}), [3])
        with self.assertRaises(Refused) as caught:
            cache_budget.check(entries, cache_budget.Declared(frozenset({V1})), reserved=0)
        self.assertIn("unstable", str(caught.exception))

    def test_off_main_entry_is_unreachable_and_pruned(self) -> None:
        # No step of the tree saves off `main`, and served runs restore
        # `main`'s scope: an entry of any other ref is never restored, under
        # a declared prefix-key or not.
        entries = [
            entry(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", ref="refs/heads/release"),
            entry(2, f"{V1}-e2e-Linux-x64-30002078-364ed4c0", ref="refs/pull/7/merge"),
            entry(3, "Linux-static-arm64-mimalloc-" + "a" * 64, ref="refs/pull/7/merge"),
        ]
        verdicts = cache_budget.classify(entries, cache_budget.Declared(frozenset({V1})))
        self.assertEqual(set(verdicts.values()), {cache_budget.Unreachable(cache_budget.Reason.OFF_MAIN)})
        self.assertEqual(self.ids(entries, {V1}), [1, 2, 3])

    def test_the_measured_store_after_the_v1_switch(self) -> None:
        # Every rust entry is v0, one shapes-examples entry is an older lock
        # generation, and no step of the tree saves the freebsd key.
        entries = [
            entry(1, "v0-rust-shapes-examples-Linux-x64-30002078-364ed4c0", "2026-12-06T13:18:30.219585Z", size=1116355853),
            entry(2, "v0-rust-shapes-examples-Linux-x64-0a77d23d-9e22855b", "2026-12-06T05:25:43.324677Z", size=1116410331),
            entry(3, "freebsd-15.1-2.2.9-amd64-v3", "2026-12-06T12:00:36.347795Z", size=1044757181),
        ]
        self.assertEqual(self.ids(entries, {cache_budget.LEGACY_PREFIX_KEY}), [2, 3])
        self.assertEqual(self.ids(entries, {V1}), [1, 2, 3])

    def test_the_v0_to_v1_switch_does_not_count_twice(self) -> None:
        # Every v0 entry of a full generation plus a full v1 generation is
        # twice the budget; only the generation a step restores is footprint.
        jobs = [f"job{n}" for n in range(10)]
        entries = [entry(n + 1, f"v0-rust-{j}-Linux-x64-30002078-364ed4c0", size=SHARE) for n, j in enumerate(jobs)]
        entries += [entry(n + 100, f"{V1}-{j}-Linux-x64-30002078-364ed4c0", size=SHARE) for n, j in enumerate(jobs)]
        self.assertIn("10 live entries", cache_budget.check(entries, cache_budget.Declared(frozenset({V1})), reserved=0))
        with self.assertRaises(Refused):
            cache_budget.check(entries, cache_budget.Declared(frozenset({V1, cache_budget.LEGACY_PREFIX_KEY})), reserved=0)

    def test_a_lock_bump_does_not_count_twice(self) -> None:
        old = [entry(n + 1, f"{V1}-job{n}-Linux-x64-30002078-9e22855b", "2026-12-05T00:00:00Z", size=SHARE) for n in range(10)]
        new = [entry(n + 100, f"{V1}-job{n}-Linux-x64-30002078-364ed4c0", "2026-12-06T00:00:00Z", size=SHARE) for n in range(10)]
        self.assertIn("older lock generation 10 entries", cache_budget.check(old + new, cache_budget.Declared(frozenset({V1})), reserved=0))

    def test_live_overflow_is_still_refused(self) -> None:
        entries = [entry(n + 1, f"{V1}-job{n}-Linux-x64-30002078-364ed4c0", size=SHARE) for n in range(10)]
        entries.append(entry(50, f"{V1}-extra-Linux-x64-30002078-364ed4c0", size=1))
        with self.assertRaises(Refused):
            cache_budget.check(entries, cache_budget.Declared(frozenset({V1})), reserved=0)

RESTORE = "actions/cache/restore@" + "0" * 40
SAVE = "actions/cache/save@" + "0" * 40
ACTIONS_CACHE = "actions/cache@" + "0" * 40
HEX_A = "a" * 64
HEX_B = "b" * 64


def cache_tree(*steps: dict, strategy: dict | None = None) -> tuple[dict, dict]:
    """One workflow job running `steps`, with no rust-cache step."""
    job: dict = {"runs-on": "ubuntu-latest", "steps": list(steps)}
    if strategy is not None:
        job["strategy"] = strategy
    return {"ci.yml": {"jobs": {"j": job}}}, {"rust-toolchain-pinned": TOOLCHAIN}


def restore(key: str, restore_keys: str | None = None, sid: str = "r") -> dict:
    w = {"path": "p", "key": key}
    if restore_keys is not None:
        w["restore-keys"] = restore_keys
    return {"id": sid, "uses": RESTORE, "with": w}


def real_declared() -> cache_budget.Declared:
    return cache_budget.declared_families(*TestPrefixKeyComposition.real_tree())


def verdict(entries: list[Entry], declared: cache_budget.Declared, eid: int) -> cache_budget.Verdict:
    return cache_budget.classify(entries, declared)[eid]


NO_TEMPLATE = cache_budget.Unreachable(cache_budget.Reason.NO_TEMPLATE)
OLDER_GENERATION = cache_budget.Unreachable(cache_budget.Reason.OLDER_GENERATION)
WEBVIEW = "Linux-X64-apt-webview-v2-ubuntu24"


class TestDeclaredLiveness(unittest.TestCase):
    """Every listed entry gets one verdict from the tree's restore
    declarations, for every key family; none is live by default."""

    def test_a_removed_save_family_is_unreachable_not_footprint(self) -> None:
        # A static-binary cache no step of the tree restores any more, beside
        # live rust-cache entries the budget still holds.
        declared = cache_budget.declared_families(*site_tree())
        removed = entry(1, "Linux-static-arm64-mimalloc-" + HEX_A, size=1_760_000_000)
        live = entry(2, K, size=cache_budget.BUDGET_BYTES - 1_000_000_000)
        self.assertEqual(verdict([removed, live], declared, 1), NO_TEMPLATE)
        summary = cache_budget.check([removed, live], declared, reserved=0)
        self.assertIn("no declared key template 1 entries 1760000000 bytes", summary)

    def test_older_hashfiles_generation_goes_newest_stays(self) -> None:
        declared = cache_budget.declared_families(
            *cache_tree(restore("cargo-x-${{ runner.os }}-${{ hashFiles('Cargo.lock') }}"))
        )
        entries = [
            entry(1, "cargo-x-Linux-" + HEX_A, "2026-12-05T00:00:00Z"),
            entry(2, "cargo-x-Linux-" + HEX_B, "2026-12-06T00:00:00Z"),
            entry(3, "cargo-x-Windows-" + HEX_A, "2026-12-04T00:00:00Z"),
            # Equal instants: the greater id is the newer save.
            entry(5, "cargo-x-macOS-" + HEX_A, "2026-12-06T00:00:00Z"),
            entry(4, "cargo-x-macOS-" + HEX_B, "2026-12-06T00:00:00Z"),
        ]
        self.assertEqual(
            cache_budget.classify(entries, declared),
            {1: OLDER_GENERATION, 2: cache_budget.Live(), 3: cache_budget.Live(), 4: OLDER_GENERATION, 5: cache_budget.Live()},
        )

    def test_restore_keys_prefix_splits_family_from_generation(self) -> None:
        declared = real_declared()
        variant, other = "0123456789abcdef", "fedcba9876543210"
        entries = [
            entry(1, f"{WEBVIEW}-{variant}-20261124.1", "2026-12-05T00:00:00Z"),
            entry(2, f"{WEBVIEW}-{variant}-20261201.1", "2026-12-06T00:00:00Z"),
            entry(3, f"{WEBVIEW}-{other}-20261124.1", "2026-12-04T00:00:00Z"),
        ]
        # A newer image restores an older one's entry by the restore-keys
        # prefix (os, arch, image os, variant): two images of one variant are
        # one family; another variant is its own family.
        self.assertEqual(
            cache_budget.classify(entries, declared),
            {1: OLDER_GENERATION, 2: cache_budget.Live(), 3: cache_budget.Live()},
        )

    def test_opaque_claim_violation_is_undecided_and_refuses(self) -> None:
        declared = real_declared()
        entries = [entry(1, f"{WEBVIEW}-0123456789abcdef-22-04")]
        self.assertIsInstance(verdict(entries, declared, 1), cache_budget.Undecided)
        with self.assertRaisesRegex(Refused, r"do not decide.*steps\.apt-image\.outputs\.image = '22-04'"):
            cache_budget.check(entries, declared, reserved=0)
        self.assertEqual(unreachable(entries, declared), [])

    def test_narrowed_matrix_value_is_unreachable_not_undecided(self) -> None:
        step = restore("tool-${{ matrix.k }}-v1")
        before = cache_budget.declared_families(*cache_tree(step, strategy={"matrix": {"k": ["a", "b"]}}))
        after = cache_budget.declared_families(*cache_tree(step, strategy={"matrix": {"k": ["a"]}}))
        entries = [entry(1, "tool-a-v1"), entry(2, "tool-b-v1", size=OVER)]
        self.assertEqual(verdict(entries, before, 2), cache_budget.Live())
        self.assertEqual(cache_budget.classify(entries, after), {1: cache_budget.Live(), 2: NO_TEMPLATE})
        cache_budget.check(entries, after, reserved=0)  # does not raise

    def test_changed_literal_is_unreachable(self) -> None:
        declared = cache_budget.declared_families(*cache_tree(restore("tree-sitter-cli-0.28.0")))
        entries = [entry(1, "tree-sitter-cli-0.27.0"), entry(2, "tree-sitter-cli-0.28.0")]
        self.assertEqual(cache_budget.classify(entries, declared), {1: NO_TEMPLATE, 2: cache_budget.Live()})

    def test_two_templates_parsing_one_key_is_undecided(self) -> None:
        declared = cache_budget.declared_families(
            *cache_tree(
                restore("tool-${{ runner.os }}-v1", sid="a"),
                restore("tool-Linux-${{ matrix.v }}", sid="b"),
                strategy={"matrix": {"v": ["v1"]}},
            )
        )
        entries = [entry(1, "tool-Linux-v1"), entry(2, "tool-Windows-v1")]
        self.assertIsInstance(verdict(entries, declared, 1), cache_budget.Undecided)
        self.assertEqual(verdict(entries, declared, 2), cache_budget.Live())
        with self.assertRaisesRegex(Refused, "2 parses under templates"):
            cache_budget.check(entries, declared, reserved=0)

    def test_key_over_512_chars_refuses_the_listing(self) -> None:
        at_cap = "k" * cache_budget.MAX_KEY_CHARS
        self.assertEqual(len(cache_budget.parse_listing(line(1, at_cap, 1))), 1)
        with self.assertRaisesRegex(Refused, "over GitHub's 512"):
            cache_budget.parse_listing(line(1, at_cap + "k", 1))

    def test_real_tree_templates_all_parse(self) -> None:
        workflows, actions = TestPrefixKeyComposition.real_tree()
        self.assertEqual(cache_budget.cache_keys.key_template_errors(workflows, actions), [])
        declared = cache_budget.declared_families(workflows, actions)
        texts = {t.text: t for t in declared.templates}
        self.assertEqual(len(texts), 2, sorted(texts))
        self.assertIn("tree-sitter-cli-0.27.0", texts)
        (webview,) = (t for t in declared.templates if "apt-webview" in t.text)
        self.assertEqual(len(webview.holes), 5)
        self.assertEqual([webview.is_family(i) for i in range(5)], [True, True, True, True, False])
        sites = cache_budget.cache_sites(workflows, actions)
        self.assertEqual(declared.prefix_keys, {cache_budget.expected_prefix_key(s) for s in sites})
        self.assertEqual(len(declared.prefix_keys), 6)

    def test_every_writer_row_has_a_key_model(self) -> None:
        keys = cache_budget.cache_keys
        rows = list(keys.CACHE_WRITERS.values())
        self.assertTrue(all(isinstance(r.key_model, keys.KeyModel) for r in rows))
        self.assertEqual({r.key_model for r in rows}, set(keys.KeyModel))
        # Each saving model is a `uses:` the oracle-release test drives.
        saving = {r.key_model for r in rows if r.key_model.saves}
        driven = {keys.cache_writer(u).key_model for u in TestOracleReservation.SAVING_USES}
        self.assertEqual(saving, driven)
        with self.assertRaises(TypeError):
            keys.CacheWriter("x")  # type: ignore[call-arg]

    def test_a_restore_prefix_reaches_an_entry_no_key_template_produces(self) -> None:
        # The literal past the restore-keys prefix moved (v1 -> v2): until a
        # v2 entry is saved, a miss restores the newest v1 entry by prefix.
        declared = cache_budget.declared_families(
            *cache_tree(restore("tool-${{ runner.os }}-v2-${{ hashFiles('x') }}", "tool-${{ runner.os }}-"))
        )
        old = entry(1, "tool-Linux-v1-" + HEX_A, "2026-12-04T00:00:00Z")
        older = entry(2, "tool-Linux-v1-" + HEX_B, "2026-12-03T00:00:00Z")
        self.assertEqual(cache_budget.classify([old, older], declared), {1: cache_budget.Live(), 2: NO_TEMPLATE})
        new = entry(3, "tool-Linux-v2-" + HEX_A, "2026-12-05T00:00:00Z")
        self.assertEqual(
            cache_budget.classify([old, older, new], declared), {1: NO_TEMPLATE, 2: NO_TEMPLATE, 3: cache_budget.Live()}
        )
        self.assertEqual(unreachable([old, older], declared), [2])

    def test_a_restore_prefix_reaches_another_templates_older_generation(self) -> None:
        # Template `b`'s family is (os); its older generation is still the
        # newest entry template `a`'s restore prefix opens under `tool-Linux-b0`.
        declared = cache_budget.declared_families(
            *cache_tree(
                restore("tool-${{ runner.os }}-b0-a", "tool-${{ runner.os }}-b0", sid="a"),
                restore("tool-${{ runner.os }}-b${{ hashFiles('y') }}", sid="b"),
            )
        )
        b0 = "0" + "a" * 63
        older, newer = entry(1, "tool-Linux-b" + b0, "2026-12-04T00:00:00Z"), entry(2, "tool-Linux-b" + HEX_B, "2026-12-05T00:00:00Z")
        self.assertEqual(cache_budget.classify([older, newer], declared), {1: cache_budget.Live(), 2: cache_budget.Live()})

    def test_an_entry_a_restore_line_opens_two_ways_is_in_both_groups(self) -> None:
        # `tool-a-` and `tool-a-x-` are two run-time prefixes: a run with
        # `k = a` restores the newest entry either opens.
        declared = cache_budget.declared_families(
            *cache_tree(restore("tool-${{ matrix.k }}-v-${{ hashFiles('x') }}", "tool-${{ matrix.k }}-"),
                        strategy={"matrix": {"k": ["a", "a-x"]}})
        )
        under_ax = entry(1, "tool-a-x-old", "2026-12-04T00:00:00Z")
        under_a = entry(2, "tool-a-old", "2026-12-05T00:00:00Z")
        older = entry(3, "tool-a-older", "2026-12-03T00:00:00Z")
        self.assertEqual(
            cache_budget.classify([under_ax, under_a, older], declared),
            {1: cache_budget.Live(), 2: cache_budget.Live(), 3: NO_TEMPLATE},
        )

    def test_an_entry_a_restore_line_opens_too_many_ways_is_undecided(self) -> None:
        values = ["a" + "-a" * n for n in range(cache_budget.MAX_PREFIX_PARSES)]
        declared = cache_budget.declared_families(
            *cache_tree(restore("tool-${{ matrix.k }}-v-${{ hashFiles('x') }}", "tool-${{ matrix.k }}-"),
                        strategy={"matrix": {"k": values}})
        )
        entries = [entry(1, "tool-" + values[-1] + "-old")]
        self.assertIsInstance(verdict(entries, declared, 1), cache_budget.Undecided)
        declared = cache_budget.declared_families(
            *cache_tree(restore("tool-${{ matrix.k }}-v-${{ hashFiles('x') }}", "tool-${{ matrix.k }}-"),
                        strategy={"matrix": {"k": values[:-1]}})
        )
        self.assertEqual(verdict(entries, declared, 1), cache_budget.Live())

    def test_an_entry_a_restore_line_opens_only_past_its_claim_is_undecided(self) -> None:
        run = {"id": "s", "run": "echo v=x >> \"$GITHUB_OUTPUT\""}
        declared = cache_budget.declared_families(
            *cache_tree(run, restore("tool-${{ steps.s.outputs.v }}-x-${{ hashFiles('x') }}", "tool-${{ steps.s.outputs.v }}-"))
        )
        entries = [entry(1, "tool-a b-old"), entry(2, "tool-ab-old")]
        self.assertIsInstance(verdict(entries, declared, 1), cache_budget.Undecided)
        self.assertEqual(verdict(entries, declared, 2), cache_budget.Live())

    def test_a_key_opens_a_longer_entry_as_a_prefix_on_an_exact_miss(self) -> None:
        # GitHub searches prefix matches of `key` itself before `restore-keys`:
        # with no `tool-Linux-v1` entry, the newest one it opens is restored.
        declared = cache_budget.declared_families(*cache_tree(restore("tool-${{ runner.os }}-v1")))
        older = entry(1, "tool-Linux-v1-a", "2026-12-04T00:00:00Z")
        newer = entry(2, "tool-Linux-v1.b", "2026-12-05T00:00:00Z")
        self.assertEqual(cache_budget.classify([older, newer], declared), {1: NO_TEMPLATE, 2: cache_budget.Live()})
        self.assertEqual(unreachable([older, newer], declared), [1])
        hit = entry(3, "tool-Linux-v1", "2026-12-03T00:00:00Z")
        self.assertEqual(
            cache_budget.classify([older, newer, hit], declared), {1: NO_TEMPLATE, 2: NO_TEMPLATE, 3: cache_budget.Live()}
        )

    def test_a_restore_line_restores_the_entry_it_equals_before_the_newest(self) -> None:
        declared = cache_budget.declared_families(
            *cache_tree(restore("tool-${{ runner.os }}-v2-${{ hashFiles('x') }}", "tool-${{ runner.os }}-"))
        )
        exact = entry(1, "tool-Linux-", "2026-12-03T00:00:00Z")
        newer = entry(2, "tool-Linux-v1-" + HEX_A, "2026-12-05T00:00:00Z")
        self.assertEqual(cache_budget.classify([exact, newer], declared), {1: cache_budget.Live(), 2: cache_budget.Live()})
        self.assertEqual(unreachable([exact, newer], declared), [])

    def test_a_trailing_step_output_in_a_key_opens_only_its_whole_token(self) -> None:
        # The runner image is one token: a strict prefix of an older image is
        # not a value the key renders, so the older generation stays prunable.
        run = {"id": "s", "run": "echo v=x >> \"$GITHUB_OUTPUT\""}
        declared = cache_budget.declared_families(
            *cache_tree(run, restore("tool-${{ runner.os }}-${{ steps.s.outputs.v }}", "tool-${{ runner.os }}-"))
        )
        older = entry(1, "tool-Linux-img20240101", "2026-12-04T00:00:00Z")
        newer = entry(2, "tool-Linux-img20240201", "2026-12-05T00:00:00Z")
        self.assertEqual(cache_budget.classify([older, newer], declared), {1: OLDER_GENERATION, 2: cache_budget.Live()})
        self.assertEqual(unreachable([older, newer], declared), [1])

    def test_an_in_class_opening_does_not_hide_one_past_the_token_class(self) -> None:
        # `v` = `a` opens `tool-a-x` only within the token class; `v` = `a-x-b`
        # (outside it) makes `key` open the entry too, so the claim decides it.
        run = {"id": "s", "run": "echo v=x >> \"$GITHUB_OUTPUT\""}
        declared = cache_budget.declared_families(*cache_tree(run, restore("tool-${{ steps.s.outputs.v }}-x")))
        past = entry(1, "tool-a-x-b-x-more", "2026-12-05T00:00:00Z")
        newer = entry(2, "tool-a-x-zzz", "2026-12-06T00:00:00Z")
        self.assertIsInstance(verdict([past, newer], declared, 1), cache_budget.Undecided)
        self.assertEqual(verdict([past, newer], declared, 2), cache_budget.Live())
        self.assertEqual(unreachable([past, newer], declared), [])

    def test_a_composite_input_counts_every_caller_spelling(self) -> None:
        # `./.github/actions/a/` runs `a`, and `with: {V: ...}` sets input `v`:
        # the value it passes is in the hole's domain, so its entry is live.
        action = {
            "inputs": {"v": {"default": "d0"}},
            "runs": {"using": "composite", "steps": [restore("tool-${{ inputs.v }}-v1")]},
        }
        workflows, _ = cache_tree(
            {"uses": "./.github/actions/a/", "with": {"V": "x1"}},
            {"uses": "./.github/actions/./a", "with": {"v": "y1"}},
        )
        declared = cache_budget.declared_families(workflows, {"a": action, "rust-toolchain-pinned": TOOLCHAIN})
        entries = [entry(1, "tool-x1-v1"), entry(2, "tool-y1-v1"), entry(3, "tool-d0-v1")]
        self.assertEqual(
            cache_budget.classify(entries, declared), {1: cache_budget.Live(), 2: cache_budget.Live(), 3: NO_TEMPLATE}
        )
        workflows, _ = cache_tree({"uses": "./.github/actions/a", "with": {"V": "x1", "v": "y1"}})
        got = "; ".join(cache_budget.cache_keys.key_template_errors(workflows, {"a": action}))
        self.assertIn("2 times under different cases", got)

    def test_a_rust_scheme_key_a_template_produces_is_undecided(self) -> None:
        declared = cache_budget.declared_families(*cache_tree(restore("v9-rust-${{ runner.os }}-tool")))
        entries = [entry(1, "v9-rust-Linux-tool")]
        self.assertIsInstance(verdict(entries, declared, 1), cache_budget.Undecided)
        self.assertEqual(unreachable(entries, declared), [])


class TestKeyTemplateRefusals(unittest.TestCase):
    """The committed half refuses every cache key the classifier could not judge."""

    def errors(self, *steps: dict, strategy: dict | None = None, actions: dict | None = None) -> str:
        workflows, _ = cache_tree(*steps, strategy=strategy)
        return "; ".join(cache_budget.cache_keys.key_template_errors(workflows, actions or {}))

    def test_a_clean_template_passes(self) -> None:
        self.assertEqual(self.errors(restore("tool-${{ runner.os }}-v1", "tool-${{ runner.os }}-")), "")

    def test_a_commit_sha_hole_is_refused(self) -> None:
        self.assertIn("github.sha", self.errors(restore("tool-${{ github.sha }}")))

    def test_an_env_hole_is_refused(self) -> None:
        self.assertIn("env.X", self.errors(restore("tool-${{ env.X }}")))

    def test_a_computed_matrix_is_refused(self) -> None:
        got = self.errors(restore("tool-${{ matrix.k }}"), strategy={"matrix": "${{ fromJSON(needs.a.outputs.m) }}"})
        self.assertIn("is an expression, not a literal matrix", got)

    def test_a_non_literal_caller_input_is_refused(self) -> None:
        action = {
            "inputs": {"v": {"required": True}},
            "runs": {"using": "composite", "steps": [restore("tool-${{ inputs.v }}")]},
        }
        workflows, _ = cache_tree({"uses": "./.github/actions/a", "with": {"v": "${{ matrix.v }}"}})
        got = "; ".join(cache_budget.cache_keys.key_template_errors(workflows, {"a": action}))
        self.assertIn("not a literal", got)

    def test_adjacent_holes_are_refused(self) -> None:
        self.assertIn("touch with no literal", self.errors(restore("tool-${{ runner.os }}${{ runner.arch }}")))

    def test_a_short_stem_is_refused(self) -> None:
        self.assertIn("no literal run of 4", self.errors(restore("ab-${{ runner.os }}")))

    def test_a_restore_key_that_is_not_a_prefix_is_refused(self) -> None:
        self.assertIn("is not a prefix of key", self.errors(restore("tool-${{ runner.os }}-v1", "other-")))

    def test_a_restore_key_ending_in_a_hole_is_refused(self) -> None:
        got = self.errors(restore("tool-${{ runner.os }}-${{ hashFiles('x') }}", "tool-${{ runner.os }}"))
        self.assertIn("ends in hole `runner.os`", got)

    def test_a_save_with_no_restore_is_refused(self) -> None:
        save = {"uses": SAVE, "if": "github.ref == 'refs/heads/main'", "with": {"path": "p", "key": "tool-${{ runner.os }}"}}
        self.assertIn("no step restores what it saves", self.errors(save))

    def test_a_matched_key_alias_is_refused(self) -> None:
        save = {"uses": SAVE, "with": {"path": "p", "key": "${{ steps.r.outputs.cache-matched-key }}"}}
        self.assertIn("cache-matched-key", self.errors(restore("tool-${{ runner.os }}"), save))

    def test_holes_over_the_ceiling_are_refused(self) -> None:
        key = "tool" + "-${{ runner.os }}" * (cache_budget.cache_keys.MAX_TEMPLATE_HOLES + 1)
        self.assertIn("holes, over", self.errors(restore(key)))

    def test_the_committed_half_carries_the_refusals(self) -> None:
        workflows, actions = site_tree()
        workflows["ci.yml"]["jobs"]["k"] = {"runs-on": "x", "steps": [restore("tool-${{ github.sha }}")]}
        with self.assertRaisesRegex(Refused, "github.sha"):
            cache_budget.check_committed(workflows, actions, "pull_request")
        with self.assertRaisesRegex(Refused, "github.sha"):
            cache_budget.declared_families(workflows, actions)


class TestDeclaredPrefixKeys(unittest.TestCase):
    def test_a_literal_and_the_v0_default(self) -> None:
        workflows, actions = declared(*site_tree())
        (want,) = cache_budget.declared_prefix_keys(workflows, actions)
        self.assertTrue(want.startswith("v1-rust-"))
        self.assertEqual(cache_budget.declared_prefix_keys(*site_tree()), frozenset({cache_budget.LEGACY_PREFIX_KEY}))

    def test_a_non_string_literal_is_refused(self) -> None:
        for bad in (7, "", ["v1"], "v1-rust-${{ env.KEY }}", "${{ matrix.key }}"):
            with self.subTest(bad=bad), self.assertRaises(Refused):
                cache_budget.declared_prefix_keys(*site_tree({"prefix-key": bad}))


class TestLoadTree(unittest.TestCase):
    """A local action is read from `action.yml` or `action.yaml`, never neither silently."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "github")
        self.workflows, self.actions = declared(*site_tree())
        write_tree(self.root, self.workflows, self.actions)
        (self.name,) = self.actions
        self.dir = os.path.join(self.root, "actions", self.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_action_yaml_is_read(self) -> None:
        os.rename(os.path.join(self.dir, "action.yml"), os.path.join(self.dir, "action.yaml"))
        self.assertEqual(cache_budget.load_tree(self.root), (self.workflows, self.actions))

    def test_both_spellings_are_refused(self) -> None:
        shutil.copy(os.path.join(self.dir, "action.yml"), os.path.join(self.dir, "action.yaml"))
        with self.assertRaises(Refused):
            cache_budget.load_tree(self.root)

    def test_the_real_tree_declares_only_v1(self) -> None:
        keys = cache_budget.declared_prefix_keys(*TestPrefixKeyComposition.real_tree())
        self.assertTrue(keys)
        self.assertTrue(all(k.startswith(f"{cache_budget.KEY_SCHEME}-") for k in keys), keys)


class TestPrune(unittest.TestCase):
    """`--prune` fails open to `ids=` (delete nothing) on every refusal."""

    def setUp(self) -> None:
        self.replies: dict[str, str | Refused] = {}
        self.calls: list[list[str]] = []
        self._gh = cache_budget._gh

        def fake(args: list[str]) -> str:
            self.calls.append(args)
            path = next(a for a in args if a.startswith("repos/"))
            reply = self.replies[path.split("?")[0]]
            if isinstance(reply, Refused):
                raise reply
            return reply

        cache_budget._gh = fake
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "github")
        workflows, actions = declared(*site_tree())
        write_tree(self.root, workflows, actions)
        (self.prefix,) = cache_budget.declared_prefix_keys(workflows, actions)
        self.out = os.path.join(self.tmp.name, "out")
        self.replies["repos/o/r/commits/main"] = SHA + "\n"
        self.replies["repos/o/r/actions/caches"] = page(
            (1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", MAIN, 1),
            (2, f"{self.prefix}-e2e-Linux-x64-30002078-364ed4c0", MAIN, 1),
            (3, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", "refs/pull/1/merge", 1),
        )

    def tearDown(self) -> None:
        cache_budget._gh = self._gh
        self.tmp.cleanup()

    def run_prune(self, **over: str) -> tuple[int, str]:
        env = {"REPO": "o/r", "GITHUB_SHA": SHA, "GITHUB_OUTPUT": self.out}
        env.update(over)
        code = cache_budget.prune(env, self.root)
        try:
            with open(self.out, encoding="utf-8") as fh:
                return code, fh.read()
        except FileNotFoundError:
            return code, ""

    def test_main_head_prunes_every_unreachable_entry(self) -> None:
        # 1: an undeclared prefix-key on main; 3: saved off main.
        self.assertEqual(self.run_prune(), (0, "ids=1 3\n"))

    def test_prune_picks_every_unreachable_family(self) -> None:
        self.replies["repos/o/r/actions/caches"] = page(
            (1, "Linux-static-arm64-mimalloc-" + "a" * 64, MAIN, 1_760_000_000),
            (2, "freebsd-cross-x86_64-" + "b" * 64, MAIN, 1),
            (3, "Linux-cfree-" + "e" * 64, MAIN, 1),
            (4, f"{self.prefix}-e2e-Linux-x64-30002078-364ed4c0", MAIN, 1),
            (5, f"{self.prefix}-e2e-Linux-x64-30002078-364ed4c0", "refs/pull/1/merge", 1),
        )
        self.assertEqual(self.run_prune(), (0, "ids=1 2 3 5\n"))

    def test_gate_and_prune_share_one_classifier(self) -> None:
        self.replies["repos/o/r/actions/caches"] = page(
            (1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", MAIN, 10),
            (2, f"{self.prefix}-e2e-Linux-x64-30002078-364ed4c0", MAIN, 200),
            (3, "Linux-static-arm64-mimalloc-" + "a" * 64, MAIN, 3000),
            (4, f"{self.prefix}-e2e-Linux-x64-30002078-364ed4c0", "refs/pull/1/merge", 40000),
        )
        listing = cache_budget.parse_listing(self.replies["repos/o/r/actions/caches"])
        declared = cache_budget.declared_families(*cache_budget.load_tree(self.root))
        picked = cache_budget.pick({"REPO": "o/r", "GITHUB_SHA": SHA}, self.root)
        self.assertEqual(picked, unreachable(listing, declared))
        self.assertEqual(picked, [1, 3, 4])
        summary = cache_budget.check(listing, declared, reserved=0)
        excluded = sum(e.size_in_bytes for e in listing if e.id in picked)
        self.assertIn(f"cache demand is {total_bytes(listing) - excluded} live", summary)

    def test_a_run_main_moved_past_prunes_nothing(self) -> None:
        self.replies["repos/o/r/commits/main"] = "d" * 40 + "\n"
        self.assertEqual(self.run_prune(), (0, "ids=\n"))
        self.assertFalse(any("repos/o/r/actions/caches?per_page=100" in a for c in self.calls for a in c))

    def test_main_moving_during_the_listing_prunes_nothing(self) -> None:
        # A newer main commit can save under a prefix-key this tree does not
        # declare while the listing is read; its fresh entries must not be
        # picked as unreachable.
        heads = iter([SHA + "\n", "d" * 40 + "\n"])
        fake = cache_budget._gh

        def moving(args: list[str]) -> str:
            if any(a.startswith("repos/o/r/commits/main") for a in args):
                self.calls.append(args)
                return next(heads)
            return fake(args)

        cache_budget._gh = moving
        self.assertEqual(self.run_prune(), (0, "ids=\n"))

    def test_every_refusal_prunes_nothing(self) -> None:
        cases: list[tuple[str, object]] = [
            ("listing", "garbage"),
            ("listing", Refused("gh api exited 1")),
            ("listing", page((1, "v0-rust-" + "a" * cache_budget.MAX_KEY_CHARS, MAIN, 1))),
            ("head", Refused("gh api exited 1")),
            ("repo", "o/r; rm"),
            ("sha", "HEAD"),
        ]
        good = dict(self.replies)
        for what, bad in cases:
            with self.subTest(what=what, bad=bad):
                self.replies.update(good)
                if os.path.exists(self.out):
                    os.remove(self.out)
                if what == "listing":
                    self.replies["repos/o/r/actions/caches"] = bad
                    result = self.run_prune()
                elif what == "head":
                    self.replies["repos/o/r/commits/main"] = bad
                    result = self.run_prune()
                elif what == "repo":
                    result = self.run_prune(REPO=bad)
                else:
                    result = self.run_prune(GITHUB_SHA=bad)
                self.assertEqual(result, (0, "ids=\n"))

    def test_an_unreadable_tree_prunes_nothing(self) -> None:
        with open(os.path.join(self.root, "workflows", "ci.yml"), "w", encoding="utf-8") as fh:
            fh.write("jobs: {j: {steps: [")
        self.assertEqual(self.run_prune(), (0, "ids=\n"))
        os.remove(os.path.join(self.root, "workflows", "ci.yml"))
        self.assertEqual(self.run_prune()[1], "ids=\nids=\n")

    def test_an_unset_output_exits_one(self) -> None:
        self.assertEqual(self.run_prune(GITHUB_OUTPUT="")[0], 1)

    def test_main_dispatches_prune(self) -> None:
        old = cache_budget.GITHUB_DIR
        cache_budget.GITHUB_DIR = self.root
        try:
            code = cache_budget.main(["--prune"], {"REPO": "o/r", "GITHUB_SHA": SHA, "GITHUB_OUTPUT": self.out})
        finally:
            cache_budget.GITHUB_DIR = old
        self.assertEqual(code, 0)
        with open(self.out, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "ids=1 3\n")


class TestJobScope(unittest.TestCase):
    """The gate never skips; the deletion runs on `main` alone, picks before deleting."""

    @staticmethod
    def job(workflow: str, name: str) -> dict:
        import strict_yaml  # noqa: PLC0415

        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "workflows", workflow)
        with open(path, encoding="utf-8") as fh:
            return strict_yaml.safe_load(fh)["jobs"][name]

    def test_the_gate_runs_on_every_event_read_only(self) -> None:
        job = self.job("ci.yml", "cache-budget")
        self.assertNotIn("if", job)
        self.assertNotIn("needs", job)
        self.assertEqual(job["permissions"], {"actions": "read"})
        runs = [str(st.get("run", "")).strip() for st in job["steps"]]
        self.assertEqual(runs[-1], "python3 .github/ci/cache_budget.py")

    def test_the_prune_runs_on_main_and_picks_before_deleting(self) -> None:
        job = self.job("static.yml", "cache-prune")
        runs = [str(st.get("run", "")) for st in job["steps"]]
        picks = [i for i, r in enumerate(runs) if r.strip() == "python3 .github/ci/cache_budget.py --prune"]
        deletes = [i for i, r in enumerate(runs) if "-X DELETE" in r]
        self.assertEqual(len(picks), 1)
        self.assertEqual(len(deletes), 1)
        self.assertLess(picks[0], deletes[0])
        self.assertEqual(job["steps"][picks[0]]["id"], "pick")
        delete = job["steps"][deletes[0]]
        self.assertEqual(delete["env"]["IDS"], "${{ steps.pick.outputs.ids }}")
        self.assertEqual(delete["if"], "${{ steps.pick.outputs.ids != '' }}")

    def test_prune_job_has_no_needs_and_runs_on_push(self) -> None:
        # The prune starts with the push, while main's head is still the run's
        # commit; waiting on the slow static jobs left it judging a moved head.
        job = self.job("static.yml", "cache-prune")
        self.assertNotIn("needs", job)
        self.assertEqual(job["if"], "github.ref == 'refs/heads/main'")
        import strict_yaml  # noqa: PLC0415

        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "workflows", "static.yml")
        with open(path, encoding="utf-8") as fh:
            doc = strict_yaml.safe_load(fh)
        triggers = doc["on"] if "on" in doc else doc[True]
        self.assertIn("main", triggers["push"]["branches"])


class TestEvents(unittest.TestCase):
    """A pull request or merge-queue run is never judged by `main`'s store."""

    def setUp(self) -> None:
        self.calls: list[list[str]] = []
        self._gh = cache_budget._gh
        self._dir = cache_budget.GITHUB_DIR

        def fake(args: list[str]) -> str:
            self.calls.append(args)
            return line(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", OVER)

        cache_budget._gh = fake
        self.tmp = tempfile.TemporaryDirectory()
        cache_budget.GITHUB_DIR = os.path.join(self.tmp.name, "github")

    def tearDown(self) -> None:
        cache_budget._gh = self._gh
        cache_budget.GITHUB_DIR = self._dir
        self.tmp.cleanup()

    def run_main(self, tree: tuple[dict, dict], event: str | None) -> int:
        shutil.rmtree(cache_budget.GITHUB_DIR, ignore_errors=True)
        write_tree(cache_budget.GITHUB_DIR, *tree)
        env = {"REPO": "o/r"}
        if event is not None:
            env["GITHUB_EVENT_NAME"] = event
        return cache_budget.main([], env)

    def test_pr_and_queue_runs_judge_the_committed_half_alone(self) -> None:
        # The listing is over budget under v0, yet a PR caused none of it.
        for event in ("pull_request", "merge_group"):
            with self.subTest(event=event):
                self.assertEqual(self.run_main(site_tree(), event), 1)  # no prefix-key: committed half refused
                self.assertEqual(self.run_main(declared(*site_tree()), event), 0)
        self.assertEqual(self.calls, [])

    def test_every_other_event_judges_the_live_store(self) -> None:
        for event in ("push", "workflow_dispatch", "schedule", "", None, "pull_request_target"):
            with self.subTest(event=event):
                self.calls.clear()
                self.assertEqual(self.run_main(site_tree(), event), 1)
                self.assertTrue(self.calls)


if __name__ == "__main__":
    unittest.main()
