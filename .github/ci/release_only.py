#!/usr/bin/env python3
"""Classify the tested commit as a pure release-please version bump.

Writes `release_only=true` to "$GITHUB_OUTPUT" only when EVERY condition holds:
  * the event is a pull_request whose head repository is this repository (a
    fork can never qualify);
  * the tested commit (`HEAD`) is the PR merge commit — exactly two parents,
    the second being the PR head — with the PR head's tree, and differs from
    its base parent (`HEAD^1`) only in RELEASE_FILES, and changes the manifest;
  * the PR carries exactly the release bot's commits on top of that base
    parent: the release commit, whose message is exactly `release_subject`
    and which changes the manifest and nothing outside
    `RELEASE_COMMIT_FILES`, optionally under the lock-sync commit, whose
    message, author and committer are exactly `SYNC_SUBJECT` and
    `BOT_IDENTITY` and which changes `Cargo.lock` alone (a human commit, a
    commit on another base, or a second commit of either kind disqualifies);
  * the manifest differs only in its root version, a plain
    `MAJOR.MINOR.PATCH` that strictly increases;
  * the manifest, `Cargo.toml` and `Cargo.lock` texts differ from the base
    only in whole lines whose one quoted old version becomes the new one (no
    comment, whitespace or line added, dropped or reordered);
  * `Cargo.toml` differs only in `workspace.package.version`, which moves
    from the base manifest version to the new one;
  * `Cargo.lock`, when changed, differs only in the `version` of workspace
    packages (those with no `source`), each from the base version to the new
    one — no third-party version, source, checksum or dependency edge;
  * `CHANGELOG.md`, when changed, is the base text with one section inserted
    before the base's first release section, headed by the new version.
Such a commit is the already-gated base plus version metadata; the cheap
phase reports its version checks and an executed trivial pass for the rest,
and the merge queue re-runs every tier on the combined tree before it lands.
The classification reads the tested tree and its commits, never the branch
name or a live API, so it describes exactly the commit whose checks it gates.
Any other diff, and any error, yields `release_only=false` (fail closed).

Inputs (env): EVENT_NAME, HEAD_REPO, REPO, PR_HEAD_SHA. Needs a checkout with
fetch-depth 3 (the merge commit, the PR head, and the PR head's parent).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass

try:
    import tomllib
except ImportError:  # Python < 3.11 outside CI.
    import tomli as tomllib  # type: ignore[no-redef]

MANIFEST = ".github/.release-please-manifest.json"
CONFIG = ".config/release-please-config.json"
CHANGELOG = "CHANGELOG.md"
CARGO_TOML = "Cargo.toml"
CARGO_LOCK = "Cargo.lock"
RELEASE_FILES = frozenset({MANIFEST, CHANGELOG, CARGO_TOML, CARGO_LOCK})
RELEASE_COMMIT_FILES = frozenset({MANIFEST, CHANGELOG, CARGO_TOML})
SYNC_COMMIT_FILES = frozenset({CARGO_LOCK})
BASE = "HEAD^1"
HEAD = "HEAD"
ROOT_PACKAGE = "."
# The branch release-please targets; its release commit subject names it.
TARGET_BRANCH = "main"
# The lock-sync commit `.github/workflows/release-please.yml` makes; that
# workflow is the SSOT and `test_release_only.py` asserts the two agree.
SYNC_SUBJECT = "chore: sync Cargo.lock to bumped workspace version"
BOT_NAME = "github-actions[bot]"
BOT_EMAIL = "github-actions[bot]@users.noreply.github.com"
_SHA = re.compile(r"[0-9a-f]{40}")
# ASCII digits only, no leading zero, at most nine digits per field.
_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_IDENTITY = re.compile(r"(?P<name>[^<>\n]*) <(?P<email>[^<>\n]*)> [0-9]{1,12} [+-][0-9]{4}")
# The commit headers admitted besides tree/parent/author/committer: a
# signature, whose continuation lines start with a space.
_SIGNATURE_HEADERS = frozenset({"gpgsig", "gpgsig-sha256"})


@dataclass(frozen=True)
class ReleaseOnly:
    version: str


@dataclass(frozen=True)
class NotReleaseOnly:
    reason: str


Verdict = ReleaseOnly | NotReleaseOnly


class Refused(Exception):
    """A proof step failed: the change is not release-only."""


@dataclass(frozen=True, order=True)
class Version:
    """A plain `MAJOR.MINOR.PATCH` release version."""

    major: int
    minor: int
    patch: int

    @staticmethod
    def parse(raw: object, what: str) -> Version:
        m = _VERSION.fullmatch(raw) if isinstance(raw, str) else None
        if m is None:
            raise Refused(f"{what} {raw!r} is not a plain MAJOR.MINOR.PATCH version")
        return Version(int(m[1]), int(m[2]), int(m[3]))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


@dataclass(frozen=True)
class Identity:
    name: str
    email: str


BOT_IDENTITY = Identity(BOT_NAME, BOT_EMAIL)


@dataclass(frozen=True)
class Commit:
    """A commit object, parsed strictly: an unknown or repeated header refuses."""

    sha: str
    tree: str
    parents: tuple[str, ...]
    author: Identity
    committer: Identity
    message: str


class Repo:
    """Read-only git access to one checkout."""

    def __init__(self, root: str) -> None:
        self.root = root

    def git(self, *args: str) -> bytes:
        return subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True).stdout

    def sha(self, rev: str) -> str:
        out = self.git("rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").decode("ascii").strip()
        if not _SHA.fullmatch(out):
            raise Refused(f"{rev} does not resolve to a commit id")
        return out

    def read_at(self, rev: str, path: str) -> str:
        return self.git("show", f"{rev}:{path}").decode("utf-8")

    def changed(self, old: str, new: str) -> frozenset[str]:
        raw = self.git("diff", "--no-renames", "-z", "--name-only", old, new, "--")
        return frozenset(p.decode("utf-8") for p in raw.split(b"\0") if p)

    def commit(self, sha: str) -> Commit:
        return parse_commit(sha, self.git("cat-file", "commit", sha).decode("utf-8"))


def _identity(raw: str, what: str) -> Identity:
    m = _IDENTITY.fullmatch(raw)
    if m is None:
        raise Refused(f"{what} line {raw!r} is malformed")
    return Identity(m["name"], m["email"])


def parse_commit(sha: str, text: str) -> Commit:
    """The commit object `text` of `sha`."""
    head, sep, message = text.partition("\n\n")
    if not sep:
        raise Refused(f"commit {sha} has no message")
    tree: str | None = None
    parents: list[str] = []
    author: Identity | None = None
    committer: Identity | None = None
    in_signature = False
    for line in head.split("\n"):
        if in_signature and line.startswith(" "):
            continue
        in_signature = False
        key, _, value = line.partition(" ")
        if key == "tree" and tree is None and _SHA.fullmatch(value):
            tree = value
        elif key == "parent" and _SHA.fullmatch(value):
            parents.append(value)
        elif key == "author" and author is None:
            author = _identity(value, "author")
        elif key == "committer" and committer is None:
            committer = _identity(value, "committer")
        elif key in _SIGNATURE_HEADERS:
            in_signature = True
        else:
            raise Refused(f"commit {sha} carries an unknown, malformed or repeated header {key!r}")
    if tree is None or author is None or committer is None:
        raise Refused(f"commit {sha} lacks a tree, author or committer header")
    return Commit(sha, tree, tuple(parents), author, committer, message)


def _subject(message: str, what: str) -> str:
    """The message, which must be one line with at most one trailing newline."""
    body = message[:-1] if message.endswith("\n") else message
    if "\n" in body:
        raise Refused(f"{what} message {message!r} is not exactly one line")
    return body


def release_subject(package: str, version: Version) -> str:
    return f"chore({TARGET_BRANCH}): release {package} {version}"


def package_name(repo: Repo) -> str:
    """The root package's name in the base's release-please config."""
    config = json.loads(repo.read_at(BASE, CONFIG))
    packages = config.get("packages") if isinstance(config, dict) else None
    root = packages.get(ROOT_PACKAGE) if isinstance(packages, dict) else None
    name = root.get("package-name") if isinstance(root, dict) else None
    if not isinstance(packages, dict) or set(packages) != {ROOT_PACKAGE} or not isinstance(name, str) or not name:
        raise Refused(f"{CONFIG} does not declare exactly one named root package")
    return name


def manifest_versions(repo: Repo) -> tuple[Version, Version]:
    """(base, new) root versions; the manifest changes nothing else and the
    new version is strictly greater."""
    base_text, head_text = repo.read_at(BASE, MANIFEST), repo.read_at(HEAD, MANIFEST)
    base, head = json.loads(base_text), json.loads(head_text)
    if not isinstance(base, dict) or not isinstance(head, dict):
        raise Refused(f"{MANIFEST} is not a JSON object")
    old = Version.parse(base.get(ROOT_PACKAGE), "base manifest version")
    new = Version.parse(head.get(ROOT_PACKAGE), "manifest version")
    rest = {k: v for k, v in base.items() if k != ROOT_PACKAGE}
    if rest != {k: v for k, v in head.items() if k != ROOT_PACKAGE}:
        raise Refused(f"{MANIFEST} changes more than the root version")
    if not new > old:
        raise Refused(f"manifest version {new} does not increase {old}")
    check_version_lines(base_text, head_text, old, new, MANIFEST, exactly=1)
    return old, new


def check_version_lines(base: str, head: str, old: Version, new: Version, what: str, *, exactly: int | None = None) -> None:
    """`head` is `base` with whole lines changed, each only by its one quoted
    `"old"` becoming `"new"` (`exactly` such lines when given): no comment,
    whitespace, key or line is added, dropped or reordered."""
    was, now = base.splitlines(keepends=True), head.splitlines(keepends=True)
    if len(was) != len(now):
        raise Refused(f"{what} adds or drops lines")
    quoted_old, quoted_new = f'"{old}"', f'"{new}"'
    swaps = 0
    for a, b in zip(was, now):
        if a == b:
            continue
        if a.count(quoted_old) != 1 or b != a.replace(quoted_old, quoted_new):
            raise Refused(f"{what} changes a line {a!r} -> {b!r} beyond the version {old} -> {new}")
        swaps += 1
    if swaps == 0 or (exactly is not None and swaps != exactly):
        raise Refused(f"{what} changes {swaps} version lines")


def _pop_workspace_version(doc: dict, what: str) -> Version:
    workspace = doc.get("workspace")
    package = workspace.get("package") if isinstance(workspace, dict) else None
    if not isinstance(package, dict):
        raise Refused(f"{what} has no [workspace.package] table")
    return Version.parse(package.pop("version", None), f"{what} workspace version")


def check_cargo_toml(repo: Repo, old: Version, new: Version) -> None:
    base_text, head_text = repo.read_at(BASE, CARGO_TOML), repo.read_at(HEAD, CARGO_TOML)
    base, head = tomllib.loads(base_text), tomllib.loads(head_text)
    base_version = _pop_workspace_version(base, f"base {CARGO_TOML}")
    head_version = _pop_workspace_version(head, CARGO_TOML)
    if (base_version, head_version) != (old, new):
        raise Refused(f"{CARGO_TOML} version moves {base_version} -> {head_version}, not {old} -> {new}")
    if base != head:
        raise Refused(f"{CARGO_TOML} changes more than the workspace version")
    check_version_lines(base_text, head_text, old, new, CARGO_TOML, exactly=1)


def _strip_workspace_versions(lock: dict, what: str) -> tuple[dict, list[object]]:
    """`lock` with each workspace package's version removed, and those versions in order."""
    packages = lock.get("package")
    if not isinstance(packages, list):
        raise Refused(f"{what} has no [[package]] list")
    stripped: list[object] = []
    versions: list[object] = []
    for pkg in packages:
        if isinstance(pkg, dict) and "source" not in pkg:
            versions.append(pkg.get("version"))
            pkg = {k: v for k, v in pkg.items() if k != "version"}
        stripped.append(pkg)
    return {**lock, "package": stripped}, versions


def check_cargo_lock(repo: Repo, old: Version, new: Version) -> None:
    base_text, head_text = repo.read_at(BASE, CARGO_LOCK), repo.read_at(HEAD, CARGO_LOCK)
    base, was = _strip_workspace_versions(tomllib.loads(base_text), f"base {CARGO_LOCK}")
    head, now = _strip_workspace_versions(tomllib.loads(head_text), CARGO_LOCK)
    if base != head or len(was) != len(now):
        raise Refused(f"{CARGO_LOCK} changes more than workspace package versions")
    for a, b in zip(was, now):
        if a != b and (a, b) != (str(old), str(new)):
            raise Refused(f"{CARGO_LOCK} moves a workspace package {a!r} -> {b!r}, not {old} -> {new}")
    check_version_lines(base_text, head_text, old, new, CARGO_LOCK)


def check_changelog(repo: Repo, new: Version) -> None:
    base = repo.read_at(BASE, CHANGELOG)
    head = repo.read_at(HEAD, CHANGELOG)
    marker = "\n## ["
    cut = base.find(marker)
    if cut < 0:
        raise Refused(f"base {CHANGELOG} has no release section to insert before")
    prefix, suffix = base[: cut + 1], base[cut + 1 :]
    if len(head) <= len(base) or not head.startswith(prefix) or not head.endswith(suffix):
        raise Refused(f"{CHANGELOG} edits existing text instead of inserting one section")
    inserted = head[len(prefix) : len(head) - len(suffix)]
    heading = f"## [{new}]"
    if not inserted.startswith(heading) or inserted[len(heading) : len(heading) + 1] not in ("(", " ", "\n"):
        raise Refused(f"{CHANGELOG} inserts a section not headed `{heading}`")
    if marker in inserted or not inserted.endswith("\n"):
        raise Refused(f"{CHANGELOG} inserts more than one whole release section")


def check_commits(repo: Repo, base: str, pr_head: str, package: str, new: Version) -> None:
    """The PR head is the release commit, optionally under the lock-sync
    commit, on top of exactly `base`."""
    tip = repo.commit(pr_head)
    if len(tip.parents) != 1:
        raise Refused(f"PR head {pr_head} is not a single-parent commit")
    if tip.parents[0] == base:
        release, sync = tip, None
    else:
        release, sync = repo.commit(tip.parents[0]), tip
        if len(release.parents) != 1 or release.parents[0] != base:
            raise Refused("the PR carries commits besides the release commit and the lock sync, or a stale base")
    want = release_subject(package, new)
    if _subject(release.message, "release commit") != want:
        raise Refused(f"release commit message {release.message!r} is not {want!r}")
    files = repo.changed(base, release.sha)
    if MANIFEST not in files or not files <= RELEASE_COMMIT_FILES:
        raise Refused(f"release commit changes {sorted(files)}, not the manifest within {sorted(RELEASE_COMMIT_FILES)}")
    if sync is None:
        return
    if _subject(sync.message, "lock-sync commit") != SYNC_SUBJECT:
        raise Refused(f"lock-sync commit message {sync.message!r} is not {SYNC_SUBJECT!r}")
    if sync.author != BOT_IDENTITY or sync.committer != BOT_IDENTITY:
        raise Refused(f"lock-sync commit is by {sync.author} / {sync.committer}, not {BOT_IDENTITY}")
    if repo.changed(release.sha, sync.sha) != SYNC_COMMIT_FILES:
        raise Refused(f"lock-sync commit changes more or other than {CARGO_LOCK}")


def disqualifier(files: list[str] | tuple[str, ...] | frozenset[str]) -> str | None:
    """Why a change of `files` cannot be release-only; None when it may be."""
    outside = sorted(f for f in files if f not in RELEASE_FILES)
    if outside:
        return f"changes {outside[0]!r}, outside the release file set"
    if MANIFEST not in files:
        return f"does not change {MANIFEST}"
    return None


def may_qualify(event: str, files: list[str] | tuple[str, ...]) -> bool:
    """False on proof `classify` yields NotReleaseOnly for `event` and `files`."""
    return event == "pull_request" and disqualifier(files) is None


def classify(root: str, env: Mapping[str, str]) -> Verdict:
    """The verdict on the checkout at `root` under the step environment `env`."""
    if env.get("EVENT_NAME") != "pull_request":
        return NotReleaseOnly("not a pull_request event")
    head_repo = env.get("HEAD_REPO", "")
    if not head_repo or head_repo != env.get("REPO", ""):
        return NotReleaseOnly(f"head repository {head_repo!r} is not this repository")
    pr_head = env.get("PR_HEAD_SHA", "")
    if not _SHA.fullmatch(pr_head):
        return NotReleaseOnly(f"PR head sha {pr_head!r} is not a commit id")
    repo = Repo(root)
    try:
        merge = repo.commit(repo.sha(HEAD))
        if len(merge.parents) != 2 or merge.parents[1] != pr_head:
            return NotReleaseOnly("tested commit is not the base + PR-head merge commit")
        base = merge.parents[0]
        if merge.tree != repo.commit(pr_head).tree:
            return NotReleaseOnly("tested commit's tree is not the PR head's tree")
        files = repo.changed(base, merge.sha)
        if (reason := disqualifier(files)) is not None:
            return NotReleaseOnly(reason)
        old, new = manifest_versions(repo)
        check_commits(repo, base, pr_head, package_name(repo), new)
        check_cargo_toml(repo, old, new)
        if CARGO_LOCK in files:
            check_cargo_lock(repo, old, new)
        if CHANGELOG in files:
            check_changelog(repo, new)
    except (Refused, ValueError, OSError, subprocess.CalledProcessError) as why:
        # ValueError covers malformed JSON, TOML and UTF-8.
        return NotReleaseOnly(str(why))
    return ReleaseOnly(str(new))


def main() -> int:
    try:
        verdict = classify(".", os.environ)
    except Exception as err:  # noqa: BLE001 — any failure must classify false.
        verdict = NotReleaseOnly(f"classifier error: {err}")
    is_release = isinstance(verdict, ReleaseOnly)
    detail = f"version {verdict.version}" if is_release else verdict.reason
    out = os.environ.get("GITHUB_OUTPUT")
    line = f"release_only={'true' if is_release else 'false'}\n"
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(line)
    else:
        sys.stdout.write(line)
    print(f"release-only: {is_release} — {detail}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
