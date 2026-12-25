#!/usr/bin/env python3
"""Refusal proofs for `release_only.py`, the release-please PR classifier.

A PR qualifies for the cheap version checks only when it is the release bot's
commits on the tested base and its diff is only version metadata. Every way a
PR must instead get the full CI (another event, a fork, a human or extra
commit, a stale base, a content change beyond a version, a malformed version,
an unreadable file or repository) gets its own test, per PRINCIPLES.md "Prove
the refusals". Pure stdlib `unittest` plus the `git` CLI; each classification
builds a scratch repository whose HEAD is the base + PR-head merge commit CI
checks out.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable, Iterator
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

_spec = importlib.util.spec_from_file_location("release_only", os.path.join(HERE, "release_only.py"))
assert _spec is not None and _spec.loader is not None
ro = importlib.util.module_from_spec(_spec)
sys.modules["release_only"] = ro
_spec.loader.exec_module(ro)

HUMAN = ro.Identity("A Maintainer", "maintainer@example.org")
BOT = ro.BOT_IDENTITY
OLD, NEW = "0.7.5", "0.7.6"
SLUG = "owner/repo"

CONFIG = json.dumps({"packages": {".": {"release-type": "simple", "package-name": "ipe"}}}, indent=2) + "\n"
SOURCE = 'source = "registry+https://github.com/rust-lang/crates.io-index"'


def manifest(version: str = OLD, **extra: str) -> str:
    return json.dumps({".": version, **extra}, indent=2) + "\n"


def cargo_toml(version: str = OLD, tail: str = "") -> str:
    return (
        '[workspace]\nmembers = ["a"]\n\n'
        f'[workspace.package]\nversion = "{version}" # x-release-please-version\nedition = "2024"\n{tail}'
    )


def cargo_lock(version: str = OLD, serde: str = "1.0.0", checksum: str = "ab") -> str:
    return (
        "version = 4\n\n"
        f'[[package]]\nname = "a"\nversion = "{version}"\ndependencies = [\n "serde",\n]\n\n'
        f'[[package]]\nname = "serde"\nversion = "{serde}"\n{SOURCE}\nchecksum = "{checksum}"\n'
    )


CHANGELOG_BASE = "# Changelog\n\n## [0.7.5](https://example.org/compare) (2026-12-01)\n\n* old\n"
SECTION = f"## [{NEW}](https://example.org/compare) (2026-12-25)\n\n* new\n\n"


def changelog(section: str = SECTION) -> str:
    cut = CHANGELOG_BASE.index("## [")
    return CHANGELOG_BASE[:cut] + section + CHANGELOG_BASE[cut:]


BASE_FILES = {
    ro.CONFIG: CONFIG,
    ro.MANIFEST: manifest(),
    ro.CARGO_TOML: cargo_toml(),
    ro.CARGO_LOCK: cargo_lock(),
    ro.CHANGELOG: CHANGELOG_BASE,
    "src.txt": "code\n",
}
RELEASE_EDITS = {ro.MANIFEST: manifest(NEW), ro.CARGO_TOML: cargo_toml(NEW), ro.CHANGELOG: changelog()}
SYNC_EDITS = {ro.CARGO_LOCK: cargo_lock(NEW)}
RELEASE_MESSAGE = f"chore(main): release ipe {NEW}"


class Git:
    """A scratch repository; every commit names its author and committer."""

    def __init__(self, root: str) -> None:
        self.root = root

    @classmethod
    def init(cls, root: str) -> Git:
        git = cls(root)
        git.run("init", "-q", "-b", "main")
        git.run("config", "commit.gpgsign", "false")
        return git

    def run(self, *args: str, author: ro.Identity = HUMAN, committer: ro.Identity | None = None) -> str:
        who = committer or author
        env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": author.name,
            "GIT_AUTHOR_EMAIL": author.email,
            "GIT_COMMITTER_NAME": who.name,
            "GIT_COMMITTER_EMAIL": who.email,
        }
        return subprocess.run(
            ["git", "-C", self.root, *args], check=True, capture_output=True, text=True, env=env
        ).stdout.strip()

    def write(self, files: dict[str, str]) -> None:
        for rel, text in files.items():
            path = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)

    def commit(
        self, message: str, files: dict[str, str] | None = None, *,
        author: ro.Identity = HUMAN, committer: ro.Identity | None = None,
    ) -> str:
        if files:
            self.write(files)
            self.run("add", "-A")
        self.run("commit", "-q", "--allow-empty", "-m", message, author=author, committer=committer)
        return self.run("rev-parse", "HEAD")


Step = Callable[[Git], None]


class Scenario:
    """The release PR: base on `main`, the PR branch's commits, then the merge
    commit CI checks out. Each field is one knob a refusal test turns."""

    def __init__(self) -> None:
        self.release: dict[str, str] | None = dict(RELEASE_EDITS)
        self.release_message = RELEASE_MESSAGE
        self.sync: dict[str, str] | None = dict(SYNC_EDITS)
        self.sync_message = ro.SYNC_SUBJECT
        self.sync_author = BOT
        self.sync_committer = BOT
        self.before_release: Step | None = None
        self.on_top: Step | None = None
        self.main_moves: Step | None = None
        self.merge_extra: dict[str, str] | None = None
        self.base_files = dict(BASE_FILES)

    @contextlib.contextmanager
    def built(self) -> Iterator[tuple[str, dict[str, str]]]:
        with tempfile.TemporaryDirectory() as root:
            git = Git.init(root)
            git.commit("base", self.base_files)
            git.run("checkout", "-q", "-b", "release-please--branches--main")
            if self.before_release is not None:
                self.before_release(git)
            if self.release is not None:
                git.commit(self.release_message, self.release)
            if self.sync is not None:
                git.commit(self.sync_message, self.sync, author=self.sync_author, committer=self.sync_committer)
            if self.on_top is not None:
                self.on_top(git)
            pr_head = git.run("rev-parse", "HEAD")
            git.run("checkout", "-q", "main")
            if self.main_moves is not None:
                self.main_moves(git)
            if self.merge_extra is None:
                git.run("merge", "-q", "--no-ff", "--no-edit", "-m", "Merge", pr_head)
            else:
                git.run("merge", "-q", "--no-ff", "--no-commit", pr_head)
                git.commit("Merge", self.merge_extra)
            yield root, pr_env(pr_head)

    def verdict(self) -> ro.Verdict:
        with self.built() as (root, env):
            return ro.classify(root, env)


def pr_env(pr_head: str, **over: str) -> dict[str, str]:
    return {"EVENT_NAME": "pull_request", "HEAD_REPO": SLUG, "REPO": SLUG, "PR_HEAD_SHA": pr_head, **over}


def scenario(**knobs: object) -> Scenario:
    s = Scenario()
    for key, value in knobs.items():
        assert hasattr(s, key), key
        setattr(s, key, value)
    return s


class Refusals(unittest.TestCase):
    def refused(self, s: Scenario, why: str = "") -> None:
        verdict = s.verdict()
        self.assertIsInstance(verdict, ro.NotReleaseOnly, verdict)
        self.assertIn(why, verdict.reason)


class TestReleaseBotPr(Refusals):
    def test_release_and_lock_sync_qualify(self) -> None:
        self.assertEqual(scenario().verdict(), ro.ReleaseOnly(NEW))

    def test_release_commit_alone_qualifies(self) -> None:
        self.assertEqual(scenario(sync=None).verdict(), ro.ReleaseOnly(NEW))

    def test_release_without_changelog_qualifies(self) -> None:
        release = {k: v for k, v in RELEASE_EDITS.items() if k != ro.CHANGELOG}
        self.assertEqual(scenario(release=release).verdict(), ro.ReleaseOnly(NEW))

    def test_minor_and_major_bumps_qualify(self) -> None:
        for new in ("0.8.0", "1.0.0"):
            with self.subTest(new=new):
                section = SECTION.replace(NEW, new)
                release = {ro.MANIFEST: manifest(new), ro.CARGO_TOML: cargo_toml(new), ro.CHANGELOG: changelog(section)}
                s = scenario(release=release, release_message=f"chore(main): release ipe {new}",
                             sync={ro.CARGO_LOCK: cargo_lock(new)})
                self.assertEqual(s.verdict(), ro.ReleaseOnly(new))


class TestEventAndRepository(unittest.TestCase):
    def test_non_pull_request_events_refused(self) -> None:
        with Scenario().built() as (root, env):
            for event in ("push", "merge_group", "pull_request_target", "schedule", "workflow_dispatch", ""):
                with self.subTest(event=event):
                    verdict = ro.classify(root, {**env, "EVENT_NAME": event})
                    self.assertIsInstance(verdict, ro.NotReleaseOnly)

    def test_missing_event_refused(self) -> None:
        with Scenario().built() as (root, env):
            del env["EVENT_NAME"]
            self.assertIsInstance(ro.classify(root, env), ro.NotReleaseOnly)

    def test_fork_or_unknown_head_repository_refused(self) -> None:
        with Scenario().built() as (root, env):
            for head_repo, repo in (("fork/repo", SLUG), ("", SLUG), ("", ""), (SLUG, ""), (SLUG.upper(), SLUG)):
                with self.subTest(head_repo=head_repo, repo=repo):
                    verdict = ro.classify(root, {**env, "HEAD_REPO": head_repo, "REPO": repo})
                    self.assertIsInstance(verdict, ro.NotReleaseOnly)

    def test_malformed_pr_head_sha_refused(self) -> None:
        with Scenario().built() as (root, env):
            sha = env["PR_HEAD_SHA"]
            for bad in ("", sha[:12], sha.upper(), sha + "\n", " " + sha, "HEAD", "HEAD^2", sha + "0"):
                with self.subTest(bad=bad):
                    self.assertIsInstance(ro.classify(root, {**env, "PR_HEAD_SHA": bad}), ro.NotReleaseOnly)

    def test_pr_head_sha_of_another_commit_refused(self) -> None:
        with Scenario().built() as (root, env):
            other = Git(root).run("rev-parse", "HEAD^1")
            verdict = ro.classify(root, {**env, "PR_HEAD_SHA": other})
            self.assertIn("not the base + PR-head merge commit", verdict.reason)

    def test_tested_commit_not_a_merge_refused(self) -> None:
        with Scenario().built() as (root, env):
            Git(root).run("checkout", "-q", env["PR_HEAD_SHA"])
            verdict = ro.classify(root, env)
            self.assertIn("not the base + PR-head merge commit", verdict.reason)

    def test_not_a_repository_refused(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            self.assertIsInstance(ro.classify(root, pr_env("0" * 40)), ro.NotReleaseOnly)

    def test_main_writes_false_when_the_classifier_cannot_read(self) -> None:
        with tempfile.TemporaryDirectory() as root, tempfile.NamedTemporaryFile("r", suffix=".out") as out:
            env = {**pr_env("0" * 40), "GITHUB_OUTPUT": out.name, "PATH": os.environ.get("PATH", "")}
            cwd = os.getcwd()
            try:
                os.chdir(root)
                with mock.patch.dict(os.environ, env, clear=True):
                    self.assertEqual(ro.main(), 0)
            finally:
                os.chdir(cwd)
            self.assertEqual(out.read(), "release_only=false\n")


class TestCommitChain(Refusals):
    def test_merge_tree_other_than_the_pr_head_refused(self) -> None:
        self.refused(scenario(merge_extra={"src.txt": "smuggled\n"}), "tree is not the PR head's tree")

    def test_human_commit_on_top_refused(self) -> None:
        def top(git: Git) -> None:
            git.commit("fix: nothing")

        self.refused(scenario(on_top=top), "besides the release commit")

    def test_human_commit_under_the_release_refused(self) -> None:
        def under(git: Git) -> None:
            git.commit("fix: nothing")

        self.refused(scenario(before_release=under), "besides the release commit")
        self.refused(scenario(before_release=under, sync=None), "release commit message")

    def test_second_sync_commit_refused(self) -> None:
        def top(git: Git) -> None:
            git.commit(ro.SYNC_SUBJECT, author=BOT)

        self.refused(scenario(on_top=top), "besides the release commit")

    def test_stale_base_refused(self) -> None:
        def advance(git: Git) -> None:
            git.commit("chore: unrelated, tree unchanged")

        self.refused(scenario(main_moves=advance), "stale base")
        self.refused(scenario(main_moves=advance, sync=None), "stale base")

    def test_merge_commit_as_pr_head_refused(self) -> None:
        def top(git: Git) -> None:
            merge = git.run("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-p", "HEAD^1", "-m", ro.SYNC_SUBJECT)
            git.run("reset", "-q", "--soft", merge)

        self.refused(scenario(on_top=top), "not a single-parent commit")

    def test_human_lock_sync_refused(self) -> None:
        for author, committer in ((HUMAN, HUMAN), (HUMAN, BOT), (BOT, HUMAN),
                                  (ro.Identity(ro.BOT_NAME, "x@example.org"), BOT),
                                  (ro.Identity("github-actions", ro.BOT_EMAIL), BOT)):
            with self.subTest(author=author, committer=committer):
                self.refused(scenario(sync_author=author, sync_committer=committer), "lock-sync commit is by")

    def test_wrong_release_message_refused(self) -> None:
        for message in (
            "chore(main): release ipe 0.7.7",
            "chore(main): release other 0.7.6",
            "chore(dev): release ipe 0.7.6",
            "chore: release ipe 0.7.6",
            "feat: bump",
            RELEASE_MESSAGE + "\n\nSigned-off-by: someone",
        ):
            with self.subTest(message=message):
                self.refused(scenario(release_message=message), "release commit message")

    def test_wrong_lock_sync_message_refused(self) -> None:
        for message in ("chore: sync Cargo.lock", ro.SYNC_SUBJECT + ".", ro.SYNC_SUBJECT + "\n\nbody", "fix: x"):
            with self.subTest(message=message):
                self.refused(scenario(sync_message=message), "lock-sync commit message")

    def test_release_commit_changing_the_lock_refused(self) -> None:
        self.refused(scenario(release={**RELEASE_EDITS, **SYNC_EDITS}, sync=None), "release commit changes")

    def test_release_commit_without_the_manifest_refused(self) -> None:
        def bump(git: Git) -> None:
            git.commit("chore: early manifest", {ro.MANIFEST: manifest(NEW)})

        release = {k: v for k, v in RELEASE_EDITS.items() if k != ro.MANIFEST}
        self.refused(scenario(before_release=bump, release=release), "")

    def test_lock_sync_changing_another_file_refused(self) -> None:
        sync = {**SYNC_EDITS, ro.CHANGELOG: changelog(SECTION + "* extra\n\n")}
        self.refused(scenario(sync=sync), "lock-sync commit changes")

    def test_lock_sync_changing_nothing_refused(self) -> None:
        self.refused(scenario(sync={}), "lock-sync commit changes")


class TestContent(Refusals):
    def test_file_outside_the_release_set_refused(self) -> None:
        for path in ("src.txt", "new/file.rs", ro.CONFIG, ".github/workflows/ci.yml"):
            with self.subTest(path=path):
                self.refused(scenario(release={**RELEASE_EDITS, path: "changed\n"}), "outside the release file set")

    def test_manifest_unchanged_refused(self) -> None:
        release = {k: v for k, v in RELEASE_EDITS.items() if k != ro.MANIFEST}
        self.refused(scenario(release=release), "does not change")

    def test_no_bump_or_downgrade_refused(self) -> None:
        for new in ("0.7.4", "0.6.9", "0.0.0"):
            with self.subTest(new=new):
                release = {**RELEASE_EDITS, ro.MANIFEST: manifest(new)}
                self.refused(scenario(release=release, release_message=f"chore(main): release ipe {new}"),
                             "does not increase")

    def test_extra_manifest_key_refused(self) -> None:
        release = {**RELEASE_EDITS, ro.MANIFEST: manifest(NEW, crates="1.0.0")}
        self.refused(scenario(release=release), "more than the root version")

    def test_manifest_layout_change_refused(self) -> None:
        release = {**RELEASE_EDITS, ro.MANIFEST: json.dumps({".": NEW}) + "\n"}
        self.refused(scenario(release=release), ro.MANIFEST)

    def test_malformed_manifest_refused(self) -> None:
        for text in ("{", "[]", '{".": 7}', '{".": "0.7.6"', "\xff"):
            with self.subTest(text=text):
                self.refused(scenario(release={**RELEASE_EDITS, ro.MANIFEST: text}), "")

    def test_cargo_toml_change_beyond_the_version_refused(self) -> None:
        for toml in (
            cargo_toml(NEW, '\n[workspace.dependencies]\nserde = "1"\n'),
            cargo_toml(NEW).replace('edition = "2024"', 'edition = "2021"'),
            cargo_toml(NEW).replace(" # x-release-please-version", ""),
            cargo_toml(NEW).replace("[workspace]\n", "[workspace]\n# note\n"),
            cargo_toml(NEW).replace("\n", "\r\n"),
        ):
            with self.subTest(toml=toml):
                self.refused(scenario(release={**RELEASE_EDITS, ro.CARGO_TOML: toml}), ro.CARGO_TOML)

    def test_cargo_toml_version_other_than_the_manifest_refused(self) -> None:
        for version in ("0.7.7", OLD):
            with self.subTest(version=version):
                self.refused(scenario(release={**RELEASE_EDITS, ro.CARGO_TOML: cargo_toml(version)}), ro.CARGO_TOML)

    def test_cargo_toml_base_version_other_than_the_manifest_refused(self) -> None:
        base = {**BASE_FILES, ro.CARGO_TOML: cargo_toml("0.7.4")}
        self.refused(scenario(base_files=base), ro.CARGO_TOML)

    def test_cargo_toml_without_a_workspace_version_refused(self) -> None:
        toml = '[workspace]\nmembers = ["a"]\n'
        self.refused(scenario(release={**RELEASE_EDITS, ro.CARGO_TOML: toml}), ro.CARGO_TOML)

    def test_malformed_cargo_toml_refused(self) -> None:
        self.refused(scenario(release={**RELEASE_EDITS, ro.CARGO_TOML: "[workspace\n"}), "")

    def test_third_party_lock_change_refused(self) -> None:
        for lock in (cargo_lock(NEW, serde="1.0.1"), cargo_lock(NEW, checksum="cd"),
                     cargo_lock(NEW).replace(' "serde",\n', ' "serde",\n "evil",\n'),
                     cargo_lock(NEW) + '\n[[package]]\nname = "evil"\nversion = "1.0.0"\n'):
            with self.subTest(lock=lock):
                self.refused(scenario(sync={ro.CARGO_LOCK: lock}), ro.CARGO_LOCK)

    def test_lock_workspace_version_not_old_to_new_refused(self) -> None:
        for version in ("0.7.7", "0.7.4"):
            with self.subTest(version=version):
                self.refused(scenario(sync={ro.CARGO_LOCK: cargo_lock(version)}), ro.CARGO_LOCK)

    def test_lock_layout_change_refused(self) -> None:
        self.refused(scenario(sync={ro.CARGO_LOCK: cargo_lock(NEW) + "# trailing\n"}), ro.CARGO_LOCK)

    def test_changelog_editing_existing_text_refused(self) -> None:
        for text in (changelog().replace("* old", "* rewritten"), changelog().replace("# Changelog", "# Log"),
                     CHANGELOG_BASE + "\n" + SECTION):
            with self.subTest(text=text):
                self.refused(scenario(release={**RELEASE_EDITS, ro.CHANGELOG: text}), ro.CHANGELOG)

    def test_changelog_section_not_headed_by_the_new_version_refused(self) -> None:
        for section in (SECTION.replace(NEW, "0.7.7"), SECTION.replace(NEW, NEW + "0"),
                        "### Notes\n\n" + SECTION, "## " + NEW + "\n\n"):
            with self.subTest(section=section):
                self.refused(scenario(release={**RELEASE_EDITS, ro.CHANGELOG: changelog(section)}), ro.CHANGELOG)

    def test_two_changelog_sections_refused(self) -> None:
        text = changelog(SECTION + "## [0.7.5](https://example.org/x)\n\n* forged\n\n")
        self.refused(scenario(release={**RELEASE_EDITS, ro.CHANGELOG: text}), ro.CHANGELOG)

    def test_base_changelog_without_a_release_section_refused(self) -> None:
        base = {**BASE_FILES, ro.CHANGELOG: "# Changelog\n"}
        release = {**RELEASE_EDITS, ro.CHANGELOG: "# Changelog\n" + SECTION}
        self.refused(scenario(base_files=base, release=release), ro.CHANGELOG)

    def test_config_without_exactly_one_named_root_package_refused(self) -> None:
        for config in (
            {"packages": {".": {"package-name": "ipe"}, "crates/x": {"package-name": "x"}}},
            {"packages": {".": {}}},
            {"packages": {".": {"package-name": ""}}},
            {"packages": {"sub": {"package-name": "ipe"}}},
            {"packages": []},
            [],
        ):
            with self.subTest(config=config):
                base = {**BASE_FILES, ro.CONFIG: json.dumps(config) + "\n"}
                self.refused(scenario(base_files=base), ro.CONFIG)


class TestParsers(unittest.TestCase):
    def test_plain_versions_parse(self) -> None:
        self.assertEqual(ro.Version.parse("0.7.6", "v"), ro.Version(0, 7, 6))
        self.assertEqual(ro.Version.parse("999999999.0.10", "v"), ro.Version(999999999, 0, 10))
        self.assertLess(ro.Version.parse("0.9.0", "v"), ro.Version.parse("0.10.0", "v"))

    def test_non_plain_versions_refused(self) -> None:
        for raw in ("0.7.06", "0.8", "0.8.0.1", "0.8.0-rc.1", "0.8.0+build", "v0.8.0", " 0.8.0", "0.8.0\n",
                    "٠.8.0", "０.8.0", "1234567890.0.0", "", "-1.0.0", 8, None, ["0.8.0"]):
            with self.subTest(raw=raw):
                with self.assertRaises(ro.Refused):
                    ro.Version.parse(raw, "v")

    def test_non_plain_manifest_version_refused_end_to_end(self) -> None:
        release = {**RELEASE_EDITS, ro.MANIFEST: manifest("0.7.06")}
        verdict = scenario(release=release, release_message="chore(main): release ipe 0.7.06").verdict()
        self.assertIsInstance(verdict, ro.NotReleaseOnly)

    def commit_text(self, *headers: str, message: str = "m\n") -> str:
        return "\n".join(headers) + "\n\n" + message

    TREE = "tree " + "a" * 40
    AUTHOR = "author A <a@x> 1700000000 +0000"
    COMMITTER = "committer A <a@x> 1700000000 +0000"

    def test_plain_and_signed_commits_parse(self) -> None:
        plain = ro.parse_commit("s", self.commit_text(self.TREE, "parent " + "b" * 40, self.AUTHOR, self.COMMITTER))
        self.assertEqual(plain.parents, ("b" * 40,))
        self.assertEqual(plain.author, ro.Identity("A", "a@x"))
        signed = self.commit_text(self.TREE, self.AUTHOR, self.COMMITTER, "gpgsig -----BEGIN-----", " body", " -----END-----")
        self.assertEqual(ro.parse_commit("s", signed).message, "m\n")

    def test_unknown_repeated_or_malformed_header_refused(self) -> None:
        for headers in (
            (self.TREE, self.AUTHOR, self.COMMITTER, "encoding ISO-8859-1"),
            (self.TREE, self.AUTHOR, self.COMMITTER, "mergetag object " + "c" * 40),
            (self.TREE, self.TREE, self.AUTHOR, self.COMMITTER),
            (self.TREE, self.AUTHOR, self.AUTHOR, self.COMMITTER),
            (self.TREE, self.AUTHOR, self.COMMITTER, self.COMMITTER),
            ("tree " + "A" * 40, self.AUTHOR, self.COMMITTER),
            (self.TREE, "parent short", self.AUTHOR, self.COMMITTER),
            (self.TREE, "author A <a@x>", self.COMMITTER),
            (self.TREE, "author A <a@x> <b@y> 1 +0000", self.COMMITTER),
            (self.TREE, self.AUTHOR),
            (self.AUTHOR, self.COMMITTER),
            (self.TREE, self.AUTHOR, self.COMMITTER, " continuation without a signature"),
        ):
            with self.subTest(headers=headers):
                with self.assertRaises(ro.Refused):
                    ro.parse_commit("s", self.commit_text(*headers))

    def test_commit_without_a_message_refused(self) -> None:
        with self.assertRaises(ro.Refused):
            ro.parse_commit("s", "\n".join((self.TREE, self.AUTHOR, self.COMMITTER)))

    def test_version_lines_admit_only_a_quoted_swap(self) -> None:
        old, new = ro.Version(0, 7, 5), ro.Version(0, 7, 6)
        ro.check_version_lines('v = "0.7.5"\n', 'v = "0.7.6"\n', old, new, "f", exactly=1)
        for base, head, exactly in (
            ('v = "0.7.5"\n', 'v = "0.7.5"\n', None),
            ('v = "0.7.5"\n', 'v = "0.7.6" # x\n', None),
            ('v = "0.7.5"\n', 'v = "0.7.6"\nw = 1\n', None),
            ('v = "0.7.5" "0.7.5"\n', 'v = "0.7.6" "0.7.6"\n', None),
            ('a = "0.7.5"\nb = "0.7.5"\n', 'a = "0.7.6"\nb = "0.7.6"\n', 1),
            ("v = 0.7.5\n", "v = 0.7.6\n", None),
        ):
            with self.subTest(base=base, head=head):
                with self.assertRaises(ro.Refused):
                    ro.check_version_lines(base, head, old, new, "f", exactly=exactly)

    def test_may_qualify_keeps_the_path_bound(self) -> None:
        self.assertTrue(ro.may_qualify("pull_request", (ro.MANIFEST, ro.CARGO_LOCK)))
        self.assertFalse(ro.may_qualify("merge_group", (ro.MANIFEST,)))
        self.assertFalse(ro.may_qualify("pull_request", (ro.CARGO_LOCK,)))
        self.assertFalse(ro.may_qualify("pull_request", (ro.MANIFEST, "src/lib.rs")))


def _read(rel: str) -> str:
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read()


class TestSingleSourceOfTruth(unittest.TestCase):
    """The classifier's bot facts mirror the workflow that makes the commits."""

    def test_lock_sync_commit_matches_the_release_workflow(self) -> None:
        workflow = _read(".github/workflows/release-please.yml")
        self.assertIn(f'git config user.name  "{ro.BOT_NAME}"', workflow)
        self.assertIn(f'git config user.email "{ro.BOT_EMAIL}"', workflow)
        self.assertIn(f'git commit -m "{ro.SYNC_SUBJECT}"', workflow)
        self.assertIn("git add Cargo.lock\n", workflow)
        self.assertIn(f"target-branch: {ro.TARGET_BRANCH}\n", workflow)

    def test_release_files_match_the_release_config(self) -> None:
        config = json.loads(_read(ro.CONFIG))
        root = config["packages"][ro.ROOT_PACKAGE]
        self.assertEqual(set(config["packages"]), {ro.ROOT_PACKAGE})
        self.assertEqual(root["changelog-path"], ro.CHANGELOG)
        self.assertEqual([f["path"] for f in root.get("extra-files", [])], [ro.CARGO_TOML])
        self.assertIn(ro.MANIFEST, _read(".github/workflows/release-please.yml"))
        self.assertEqual(set(json.loads(_read(ro.MANIFEST))), {ro.ROOT_PACKAGE})

    def test_live_workspace_version_line_is_the_one_swap(self) -> None:
        version = json.loads(_read(ro.MANIFEST))[ro.ROOT_PACKAGE]
        lines = [ln for ln in _read(ro.CARGO_TOML).splitlines() if f'"{version}"' in ln]
        self.assertEqual(lines, [f'version = "{version}" # x-release-please-version'])


TRIVIAL_JOBS = (
    "fmt", "clippy", "windows-check", "diagnostic-tone", "explain-examples", "doc-examples",
    "quick-check", "shapes-examples", "first-party-check-floor", "build-tools",
    "stdlib-docs-drift", "env-docs-drift", "capabilities-docs-drift", "cli-docs-drift",
    "requirements-docs-drift", "cli-transcripts-drift", "markdown-parity",
)
RUN = "needs.changes.outputs.release_only == 'true'"
SKIP = "needs.changes.outputs.release_only != 'true'"


class TestCiWiring(unittest.TestCase):
    """The cheap contexts a release PR reports as an executed trivial pass."""

    @classmethod
    def setUpClass(cls) -> None:
        import yaml  # noqa: PLC0415  # PyYAML, present on the CI runner

        cls.jobs = yaml.safe_load(_read(".github/workflows/ci.yml"))["jobs"]

    def test_each_trivial_job_runs_its_pass_and_skips_its_work(self) -> None:
        for job_id in TRIVIAL_JOBS:
            with self.subTest(job=job_id):
                job = self.jobs[job_id]
                self.assertTrue(str(job["if"]).endswith(f") || {RUN}"), job["if"])
                first, *rest = job["steps"]
                self.assertEqual(first["if"], RUN)
                self.assertIn("trivial pass, not a skip", first["run"])
                self.assertEqual(set(first), {"name", "if", "run"})
                self.assertTrue(rest)
                for step in rest:
                    self.assertEqual(step.get("if"), SKIP, step)

    def test_classifier_reads_the_pr_head_with_enough_history(self) -> None:
        changes = self.jobs["changes"]
        step = next(s for s in changes["steps"] if s.get("id") == "release")
        self.assertEqual(step["run"], "python3 .github/ci/release_only.py")
        self.assertEqual(step["env"]["PR_HEAD_SHA"], "${{ github.event.pull_request.head.sha }}")
        self.assertEqual(step["env"]["EVENT_NAME"], "${{ github.event_name }}")
        checkout = changes["steps"][0]
        self.assertTrue(str(checkout["with"]["fetch-depth"]).endswith("|| '3' }}"), checkout)

    def test_release_only_is_never_computed_off_a_pull_request(self) -> None:
        with Scenario().built() as (root, env):
            for event in ("merge_group", "push"):
                self.assertIsInstance(ro.classify(root, {**env, "EVENT_NAME": event}), ro.NotReleaseOnly)


if __name__ == "__main__":
    unittest.main()
