#!/usr/bin/env python3
"""Tests for `cache_budget`: the listing must be read in full, the total must
stay under budget, and one rust-cache job prefix must carry one key family —
each a fail-CLOSED refusal (the opposite of `cache_prune`'s fail-open "delete
nothing")."""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cache_budget  # noqa: E402
from cache_budget import Entry, Refused  # noqa: E402

MAIN = "refs/heads/main"
GiB = 1024**3


def page(*entries: tuple[int, str, str, int], total: int | None = None) -> str:
    caches = [{"id": i, "key": k, "ref": r, "size_in_bytes": s} for i, k, r, s in entries]
    return json.dumps({"total_count": len(caches) if total is None else total, "actions_caches": caches})


def line(eid: int, key: str, size: int, ref: str = MAIN) -> str:
    return page((eid, key, ref, size))


class TestKeyFamilies(unittest.TestCase):
    def test_one_env_hash_per_prefix_is_stable(self) -> None:
        entries = [
            Entry(1, "v0-rust-test-prep-Linux-x64-ce837e4a-9e22855b", MAIN, 1),
            Entry(2, "v0-rust-test-prep-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})

    def test_two_env_hashes_for_one_prefix_is_unstable(self) -> None:
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1),
            Entry(2, "v0-rust-e2e-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1),
        ]
        self.assertEqual(
            cache_budget.unstable_families(entries),
            {"v0-rust-e2e-Linux-x64": {"0a77d23d", "ce837e4a"}},
        )

    def test_different_job_prefixes_are_judged_apart(self) -> None:
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1),
            Entry(2, "v0-rust-test-prep-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1),
        ]
        self.assertEqual(cache_budget.unstable_families(entries), {})

    def test_keys_outside_the_rust_cache_scheme_carry_no_family(self) -> None:
        entries = [Entry(1, "Linux-static-dlmalloc-" + "a" * 64, MAIN, 1)]
        self.assertEqual(cache_budget.key_families(entries), {})


class TestCheck(unittest.TestCase):
    def test_under_budget_one_family_passes(self) -> None:
        entries = [Entry(1, "v0-rust-test-prep-Linux-x64-ce837e4a-9e22855b", MAIN, 5 * GiB)]
        self.assertIn("one key family per rust-cache job prefix", cache_budget.check(entries))

    def test_over_budget_is_refused(self) -> None:
        entries = [Entry(1, "k", MAIN, int(9.1 * GiB))]
        with self.assertRaises(Refused):
            cache_budget.check(entries)

    def test_exactly_at_budget_passes(self) -> None:
        entries = [Entry(1, "k", MAIN, cache_budget.BUDGET_BYTES)]
        cache_budget.check(entries)  # does not raise

    def test_one_byte_over_budget_is_refused(self) -> None:
        entries = [Entry(1, "k", MAIN, cache_budget.BUDGET_BYTES + 1)]
        with self.assertRaises(Refused):
            cache_budget.check(entries)

    def test_unstable_family_is_refused_even_under_budget(self) -> None:
        entries = [
            Entry(1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1),
            Entry(2, "v0-rust-e2e-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1),
        ]
        with self.assertRaises(Refused):
            cache_budget.check(entries)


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
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "k", "ref": MAIN}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "k", "ref": MAIN, "size_in_bytes": 1, "x": 0}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"id": "1", "key": "k", "ref": MAIN, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "", "ref": MAIN, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "k", "ref": None, "size_in_bytes": 1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "k", "ref": MAIN, "size_in_bytes": -1}]}),
            json.dumps({"total_count": 1, "actions_caches": [{"id": 1, "key": "k", "ref": MAIN, "size_in_bytes": True}]}),
            page((1, "a", MAIN, 1), total=2) + "\n" + page((1, "b", MAIN, 1), total=2),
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


class TestMain(unittest.TestCase):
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

    def tearDown(self) -> None:
        cache_budget._gh = self._gh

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

    def test_over_budget_exits_one(self) -> None:
        self.replies["repos/o/r/actions/caches"] = line(1, "k", int(9.1 * GiB))
        self.assertEqual(cache_budget.main([], self.env()), 1)

    def test_unstable_family_exits_one(self) -> None:
        self.replies["repos/o/r/actions/caches"] = page(
            (1, "v0-rust-e2e-Linux-x64-0a77d23d-9e22855b", MAIN, 1),
            (2, "v0-rust-e2e-Linux-x64-ce837e4a-aaaaaaaa", MAIN, 1),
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


if __name__ == "__main__":
    unittest.main()
