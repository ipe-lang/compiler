#!/usr/bin/env python3
"""Tests for `cache_budget`: the listing must be read in full, the total must
stay under budget, and one rust-cache key family (job prefix + lock_hash)
must carry one env_hash, and every rust-cache step's `prefix-key` must name
the composition of its committed `env_hash` inputs —
each a fail-CLOSED refusal (the opposite of `cache_prune`'s fail-open "delete
nothing")."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cache_budget  # noqa: E402
from cache_budget import Entry, Refused  # noqa: E402

MAIN = "refs/heads/main"
GiB = 1024**3
# One byte over the budget, and a tenth of it.
OVER = cache_budget.BUDGET_BYTES + 1
SHARE = cache_budget.BUDGET_BYTES // 10
STAMP = "2026-12-06T13:19:17.066417Z"
T0 = cache_budget.parse_created(STAMP, "test")
# Every prefix-key the fixtures below save under, so `check` judges them all live.
EVERY = frozenset({"v0-rust", "v1-rust-aaaaaaaa", "v1-rust-bbbbbbbb"})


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

    def test_a_scheme_key_of_unknown_shape_is_refused(self) -> None:
        for key in (
            "v1-rust-linux-arm64-tier2-Linux-arm64-849359f8-364ed4c0",  # no composition digest
            "v2-rust-bbbbbbbb-e2e-Linux-x64-849359f8-364ed4c0",  # a scheme this check does not know
            "v1-rust-bbbbbbbb-e2e-Linux-x64-849359f8",  # no lock_hash
        ):
            with self.subTest(key=key), self.assertRaises(Refused):
                cache_budget.check([Entry(1, key, MAIN, 1, T0)], EVERY, reserved=0)


class TestCheck(unittest.TestCase):
    def test_under_budget_one_family_passes(self) -> None:
        entries = [Entry(1, "v0-rust-test-prep-Linux-x64-ce837e4a-9e22855b", MAIN, 5 * GiB, T0)]
        self.assertIn("one env_hash per rust-cache key family", cache_budget.check(entries, EVERY, reserved=0))

    def test_over_budget_is_refused(self) -> None:
        entries = [Entry(1, "k", MAIN, OVER, T0)]
        with self.assertRaises(Refused):
            cache_budget.check(entries, EVERY, reserved=0)

    def test_the_budget_is_githubs_decimal_10_gb(self) -> None:
        # GitHub documents the cap as 10 GB; a GiB reading would certify a
        # store GitHub is already evicting from, a 9 GiB one refuse a legal one.
        cache_budget.check([Entry(1, "k", MAIN, 10_000_000_000, T0)], EVERY, reserved=0)  # does not raise
        with self.assertRaises(Refused):
            cache_budget.check([Entry(1, "k", MAIN, 10_000_000_001, T0)], EVERY, reserved=0)

    def test_exactly_at_budget_passes(self) -> None:
        entries = [Entry(1, "k", MAIN, cache_budget.BUDGET_BYTES, T0)]
        cache_budget.check(entries, EVERY, reserved=0)  # does not raise

    def test_one_byte_over_budget_is_refused(self) -> None:
        entries = [Entry(1, "k", MAIN, cache_budget.BUDGET_BYTES + 1, T0)]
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
    ROOM = cache_budget.BUDGET_BYTES - cache_budget.ORACLE_RESERVED_BYTES

    def test_live_plus_reservation_at_budget_passes(self) -> None:
        cache_budget.check([Entry(1, "k", MAIN, self.ROOM, T0)], EVERY, reserved=self.ORACLE)  # does not raise

    def test_live_plus_reservation_one_byte_over_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, "reserved, over"):
            cache_budget.check([Entry(1, "k", MAIN, self.ROOM + 1, T0)], EVERY, reserved=self.ORACLE)

    def test_negative_reservation_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, "negative"):
            cache_budget.check([Entry(1, "k", MAIN, 1, T0)], EVERY, reserved=-1)

    def test_reserved_while_no_step_saves_the_oracle(self) -> None:
        self.assertEqual(cache_budget.oracle_reservation(*site_tree()), self.ORACLE)

    def test_released_once_a_step_saves_the_oracle(self) -> None:
        for uses in (CACHE["uses"], "actions/cache/save@0000000000000000000000000000000000000000"):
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
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "k", "ref": MAIN}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "k", "ref": MAIN, "size_in_bytes": 1, "x": 0}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": "1", "key": "k", "ref": MAIN, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "", "ref": MAIN, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "k", "ref": None, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "k", "ref": MAIN, "size_in_bytes": -1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"created_at": STAMP, "id": 1, "key": "k", "ref": MAIN, "size_in_bytes": True}]}),
            page((1, "a", MAIN, 1), total=2) + "\n" + page((1, "b", MAIN, 1), total=2),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "k", "ref": MAIN, "size_in_bytes": 1}]}),
            *(
                json.dumps({"total_count": 1, "actions_caches": [{"created_at": stamp, "id": 1, "key": "k", "ref": MAIN, "size_in_bytes": 1}]})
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
        over = [(i, "k", MAIN, 1) for i in range(1, cache_budget.MAX_ENTRIES + 2)]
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
        self.replies["repos/o/r/actions/caches"] = line(1, "k", room + 1)
        self.assertEqual(cache_budget.main([], self.env()), 1)
        self.replies["repos/o/r/actions/caches"] = line(1, "k", room)
        self.assertEqual(cache_budget.main([], self.env()), 0)

    def test_over_budget_exits_one(self) -> None:
        self.replies["repos/o/r/actions/caches"] = line(1, "k", OVER)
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


class TestSuperseded(unittest.TestCase):
    """`--prune` picks exactly the `main` rust-cache entries no current step
    can restore, and never one of a family's newest lock generation."""

    def ids(self, entries: list[Entry], declared: set[str]) -> list[int]:
        return [e.id for e in cache_budget.superseded(entries, frozenset(declared))]

    def test_v0_entries_go_once_every_step_is_v1(self) -> None:
        entries = [
            entry(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0"),
            entry(2, f"{V1}-e2e-Linux-x64-30002078-364ed4c0"),
            entry(3, "Linux-cfree-" + "e" * 64),
        ]
        self.assertEqual(self.ids(entries, {V1}), [1])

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
            cache_budget.check(entries, frozenset({V1}), reserved=0)
        self.assertIn("unstable", str(caught.exception))

    def test_only_main_entries_are_picked(self) -> None:
        entries = [
            entry(1, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", ref="refs/heads/release"),
            entry(2, "v0-rust-e2e-Linux-x64-30002078-364ed4c0", ref="refs/pull/7/merge"),
        ]
        self.assertEqual(self.ids(entries, {V1}), [])

    def test_a_malformed_scheme_key_is_refused(self) -> None:
        with self.assertRaises(Refused):
            cache_budget.superseded([entry(1, "v2-rust-e2e-Linux-x64-30002078-364ed4c0")], frozenset({V1}))

    def test_the_measured_store_after_the_v1_switch(self) -> None:
        # The listing that refused PR #4299: every rust entry is v0, and one
        # shapes-examples entry is an older lock generation.
        entries = [
            entry(1, "v0-rust-shapes-examples-Linux-x64-30002078-364ed4c0", "2026-12-06T13:18:30.219585Z", size=1116355853),
            entry(2, "v0-rust-shapes-examples-Linux-x64-0a77d23d-9e22855b", "2026-12-06T05:25:43.324677Z", size=1116410331),
            entry(3, "freebsd-15.1-2.2.9-amd64-v3", "2026-12-06T12:00:36.347795Z", size=1044757181),
        ]
        self.assertEqual(self.ids(entries, {cache_budget.LEGACY_PREFIX_KEY}), [2])
        self.assertEqual(self.ids(entries, {V1}), [1, 2])

    def test_the_v0_to_v1_switch_does_not_count_twice(self) -> None:
        # Every v0 entry of a full generation plus a full v1 generation is
        # twice the budget; only the generation a step restores is footprint.
        jobs = [f"job{n}" for n in range(10)]
        entries = [entry(n + 1, f"v0-rust-{j}-Linux-x64-30002078-364ed4c0", size=SHARE) for n, j in enumerate(jobs)]
        entries += [entry(n + 100, f"{V1}-{j}-Linux-x64-30002078-364ed4c0", size=SHARE) for n, j in enumerate(jobs)]
        self.assertIn("10 live entries", cache_budget.check(entries, frozenset({V1}), reserved=0))
        with self.assertRaises(Refused):
            cache_budget.check(entries, frozenset({V1, cache_budget.LEGACY_PREFIX_KEY}), reserved=0)

    def test_a_lock_bump_does_not_count_twice(self) -> None:
        old = [entry(n + 1, f"{V1}-job{n}-Linux-x64-30002078-9e22855b", "2026-12-05T00:00:00Z", size=SHARE) for n in range(10)]
        new = [entry(n + 100, f"{V1}-job{n}-Linux-x64-30002078-364ed4c0", "2026-12-06T00:00:00Z", size=SHARE) for n in range(10)]
        self.assertIn("10 unreachable", cache_budget.check(old + new, frozenset({V1}), reserved=0))

    def test_live_overflow_is_still_refused(self) -> None:
        entries = [entry(n + 1, f"{V1}-job{n}-Linux-x64-30002078-364ed4c0", size=SHARE) for n in range(10)]
        entries.append(entry(50, "freebsd-15.1-2.2.9-amd64-v3", size=1))
        with self.assertRaises(Refused):
            cache_budget.check(entries, frozenset({V1}), reserved=0)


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

    def test_main_head_prunes_the_undeclared_main_entries(self) -> None:
        self.assertEqual(self.run_prune(), (0, "ids=1\n"))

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
            ("listing", page((1, "v2-rust-e2e-Linux-x64-30002078-364ed4c0", MAIN, 1))),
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
            self.assertEqual(fh.read(), "ids=1\n")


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
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        runs = [str(st.get("run", "")) for st in job["steps"]]
        pick = next(i for i, r in enumerate(runs) if r.strip() == "python3 .github/ci/cache_budget.py --prune")
        deletes = [i for i, r in enumerate(runs) if "-X DELETE" in r]
        self.assertTrue(deletes)
        self.assertLess(pick, min(deletes))
        guarded = [st for st in job["steps"] if "pick-rust" in str(st.get("env", {}).get("IDS", ""))]
        self.assertEqual(len(guarded), 1)
        self.assertEqual(guarded[0]["if"], "${{ steps.pick-rust.outputs.ids != '' }}")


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
