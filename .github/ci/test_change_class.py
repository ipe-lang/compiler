#!/usr/bin/env python3
"""Refusal proofs for `change_class.py`, the fail-closed CI change classifier.

Every way a scope must be forced to run (an unknown path, an unreadable or
empty diff, a non-PR event, a crash) and every way the PROSE-set guard must
refuse (a reader of a PROSE path, a crate under it, a foreign path filter) gets
its own test, per PRINCIPLES.md "Prove the refusals". So does `relevance.py`,
which reads this table through the workflows' job conditions: `RELEVANCE_CASES`
is the case table CI's skip decision and the local gate's selection are both
checked against (`test_local_gate.py` imports it). Pure stdlib `unittest`
plus the `git` CLI; each diff test builds a scratch repository.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

_spec = importlib.util.spec_from_file_location("change_class", os.path.join(HERE, "change_class.py"))
assert _spec is not None and _spec.loader is not None
cc = importlib.util.module_from_spec(_spec)
sys.modules["change_class"] = cc
_spec.loader.exec_module(cc)

ALL_SCOPES = tuple(cc.SCOPES)


def _git(root: str, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@t",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t",
    }
    return subprocess.run(
        ["git", "-C", root, *args], check=True, capture_output=True, text=True, env=env
    ).stdout.strip()


def _write(root: str, rel: str, text: str = "x\n") -> None:
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


class PrRepo:
    """A scratch repo whose HEAD is the base + PR-head merge commit CI checks out."""

    def __init__(self, changed: dict[str, str]) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        _git(self.root, "init", "-q", "-b", "main")
        _write(self.root, "README.md")
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "-m", "base")
        self.base = _git(self.root, "rev-parse", "HEAD")
        _git(self.root, "checkout", "-q", "-b", "pr")
        for rel, text in changed.items():
            _write(self.root, rel, text)
        if changed:
            _git(self.root, "add", "-A")
            _git(self.root, "commit", "-q", "-m", "pr")
        else:
            _git(self.root, "commit", "-q", "--allow-empty", "-m", "pr")
        self.head = _git(self.root, "rev-parse", "HEAD")
        _git(self.root, "checkout", "-q", "main")
        _git(self.root, "merge", "-q", "--no-ff", "-m", "merge", "pr")

    def env(self, **extra: str) -> dict[str, str]:
        return {"EVENT_NAME": "pull_request", "PR_HEAD_SHA": self.head, **extra}

    def close(self) -> None:
        self._tmp.cleanup()


class ClassifyTest(unittest.TestCase):
    def classify(self, changed: dict[str, str], **env: str) -> dict[str, bool]:
        repo = PrRepo(changed)
        self.addCleanup(repo.close)
        return cc.classify(repo.root, {**repo.env(), **env}, ALL_SCOPES)

    def test_prose_only_pr_skips_every_scope(self) -> None:
        result = self.classify({"docs/adr/0999-x.md": "a\n", "CONTRIBUTING.md": "b\n", "misc/n.md": "c\n"})
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, False))

    def test_unlisted_ci_input_runs_every_scope(self) -> None:
        for path in ("tools/e2e-support/src/lib.rs", ".config/nextest.toml", "tests/x.rs", "examples/a/Main.ipe"):
            with self.subTest(path=path):
                self.assertEqual(self.classify({path: "x\n"}), dict.fromkeys(ALL_SCOPES, True))

    def test_unknown_top_level_path_runs_every_scope(self) -> None:
        self.assertEqual(self.classify({"brand-new-dir/thing.txt": "x\n"}), dict.fromkeys(ALL_SCOPES, True))

    def test_read_markdown_is_not_prose(self) -> None:
        for path in (
            "README.md",
            "AGENTS.md",
            "PRINCIPLES.md",
            "docs/constructs/let.md",
            "docs/guide/install.md",
            "docs/topics/shapes.md",
            "CHANGELOG.md",
        ):
            with self.subTest(path=path):
                self.assertTrue(self.classify({path: "changed\n"})["code"])

    def test_narrow_scope_skips_only_on_an_unrelated_scoped_root(self) -> None:
        result = self.classify({"src/ipe-fmt/src/lib.rs": "x\n"})
        self.assertTrue(result["code"])
        self.assertTrue(result["panic_scan"])
        self.assertTrue(result["playground"])
        self.assertFalse(result["emit"])
        self.assertFalse(result["sanitize"])
        self.assertFalse(result["wasm"])
        self.assertFalse(result["editors"])
        self.assertFalse(result["grammar"])
        self.assertFalse(result["mobile"])

    def test_mobile_runs_on_the_shell_generator_and_what_it_splices(self) -> None:
        for path in (
            "src/ipe-cli/src/pack/mobile.rs",
            "src/ipe-cli/src/pack/permissions.rs",
            "src/ipe-cli/text/messages.md",
            "src/ipe-cli/src/project.rs",
            "src/runtime/rust/src/csp.rs",
            "src/stdlib/Ipe/Browser/Push.ipe",
            # Outside the scoped roots: the job's script and workflow force it.
            "tools/scripts/android-shell-build/run.sh",
            ".github/workflows/ci.yml",
        ):
            with self.subTest(path=path):
                self.assertTrue(self.classify({path: "x\n"})["mobile"])

    def test_mobile_skips_a_compiler_only_change(self) -> None:
        for path in ("src/compiler/types/src/constrain.rs", "src/ipe-cli/src/driver/commands.rs"):
            with self.subTest(path=path):
                self.assertFalse(self.classify({path: "x\n"})["mobile"])

    def test_narrow_scope_runs_on_its_pattern(self) -> None:
        self.assertTrue(self.classify({"src/runtime/rust/src/lib.rs": "x\n"})["emit"])
        self.assertTrue(self.classify({"editors/tree-sitter-ipe/grammar.js": "x\n"})["grammar"])
        self.assertTrue(self.classify({"src/stdlib/Ipe/List.ipe": "x\n"})["grammar"])

    def test_runtime_closure_forces_every_runtime_scope(self) -> None:
        # The runtime compiles against these crates, so each runtime tier runs.
        for path in ("src/compiler/diagnostics/src/lib.rs", "src/compiler/path-core/src/lib.rs"):
            with self.subTest(path=path):
                result = self.classify({path: "x\n"})
                self.assertTrue(result["emit"])
                self.assertTrue(result["sanitize"])
                self.assertTrue(result["wasm"])

    def test_sanitize_covers_its_crates_beyond_emit(self) -> None:
        for path in ("src/compiler/canon/src/lib.rs", "src/compiler/ffi/src/lib.rs", "src/compiler/fs_open/src/lib.rs", "src/ffi-bindgen-macro/src/lib.rs"):
            with self.subTest(path=path):
                result = self.classify({path: "x\n"})
                self.assertTrue(result["sanitize"])
                self.assertFalse(result["emit"])

    def test_reference_page_runs_only_the_scopes_that_read_it(self) -> None:
        result = self.classify({"docs/reference/cli.md": "x\n"})
        for scope in ("code", "sanitize", "playground"):
            with self.subTest(scope=scope):
                self.assertTrue(result[scope])
        for scope in ("emit", "wasm", "editors", "panic_scan", "grammar", "mobile"):
            with self.subTest(scope=scope):
                self.assertFalse(result[scope])

    def test_empty_diff_runs_every_scope(self) -> None:
        self.assertEqual(self.classify({}), dict.fromkeys(ALL_SCOPES, True))

    def test_wrong_pr_head_runs_every_scope(self) -> None:
        result = self.classify({"misc/n.md": "x\n"}, PR_HEAD_SHA="0" * 40)
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_missing_pr_head_runs_every_scope(self) -> None:
        result = self.classify({"misc/n.md": "x\n"}, PR_HEAD_SHA="")
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_non_merge_head_runs_every_scope(self) -> None:
        repo = PrRepo({"misc/n.md": "x\n"})
        self.addCleanup(repo.close)
        _git(repo.root, "checkout", "-q", repo.head)
        result = cc.classify(repo.root, repo.env(), ALL_SCOPES)
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_non_pr_event_runs_every_scope(self) -> None:
        for event in ("push", "schedule", "workflow_dispatch", ""):
            with self.subTest(event=event):
                result = self.classify({"misc/n.md": "x\n"}, EVENT_NAME=event)
                self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_merge_group_without_base_runs_every_scope(self) -> None:
        result = self.classify({"misc/n.md": "x\n"}, EVENT_NAME="merge_group")
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_merge_group_with_unfetched_base_runs_every_scope(self) -> None:
        result = self.classify({"misc/n.md": "x\n"}, EVENT_NAME="merge_group", MERGE_GROUP_BASE_SHA="1" * 40)
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_merge_group_prose_only_skips(self) -> None:
        repo = PrRepo({"misc/n.md": "x\n"})
        self.addCleanup(repo.close)
        env = {"EVENT_NAME": "merge_group", "MERGE_GROUP_BASE_SHA": repo.base}
        self.assertFalse(cc.classify(repo.root, env, ("code",))["code"])

    def test_unreadable_repository_runs_every_scope(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            result = cc.classify(empty, {"EVENT_NAME": "pull_request", "PR_HEAD_SHA": "a"}, ALL_SCOPES)
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_classifier_crash_runs_every_scope(self) -> None:
        with mock.patch.object(cc, "read_diff", side_effect=RuntimeError("boom")):
            result = cc.classify(REPO, {}, ALL_SCOPES)
        self.assertEqual(result, dict.fromkeys(ALL_SCOPES, True))

    def test_unknown_scope_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            cc.classify(REPO, {}, ("code", "no-such-scope"))


class ScopeFlagsTest(unittest.TestCase):
    def test_every_scope_has_its_flag(self) -> None:
        flags = ["--" + s.replace("_", "-") for s in ALL_SCOPES]
        self.assertEqual(cc.scope_flags(flags), ALL_SCOPES)
        self.assertEqual(cc.scope_flags(["--panic-scan"]), ("panic_scan",))

    def test_malformed_scope_flags_are_refused(self) -> None:
        for argv in (
            [],
            ["code"],
            ["-code"],
            ["--panic_scan"],
            ["--Code"],
            ["--no-such-scope"],
            ["--code", "--code"],
            ["--code", "classify"],
            ["--code="],
        ):
            with self.subTest(argv=argv):
                self.assertIsNone(cc.scope_flags(argv))

    def test_usage_error_exits_nonzero_and_writes_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": out}), mock.patch("sys.stderr"):
                self.assertEqual(cc.main(["classify", "code"]), 2)
            self.assertFalse(os.path.exists(out))


class ProseGuardToolTest(unittest.TestCase):
    """`prose_guard.py`, the verdict tool over `guard()`."""

    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location("prose_guard", os.path.join(HERE, "prose_guard.py"))
        assert spec is not None and spec.loader is not None
        self.pg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.pg)

    def test_guard_error_fails_the_verdict(self) -> None:
        with mock.patch.object(self.pg.change_class, "guard", return_value=["a reader"]), mock.patch("sys.stderr"):
            self.assertEqual(self.pg.main([]), 1)

    def test_sound_set_passes(self) -> None:
        with mock.patch.object(self.pg.change_class, "guard", return_value=[]), mock.patch("sys.stdout"):
            self.assertEqual(self.pg.main([]), 0)

    def test_any_argument_is_refused(self) -> None:
        with mock.patch("sys.stderr"):
            self.assertEqual(self.pg.main(["guard"]), 2)


class GlobTest(unittest.TestCase):
    def test_star_stays_within_one_segment(self) -> None:
        self.assertIsNone(cc.glob_regex("src/*.rs").match("src/a/b.rs"))
        self.assertIsNotNone(cc.glob_regex("src/**/*.rs").match("src/b.rs"))
        self.assertIsNotNone(cc.glob_regex("src/**/*.rs").match("src/a/b.rs"))
        self.assertIsNone(cc.glob_regex("src/**/*.rs").match("src/a/b.rsx"))


class GuardTest(unittest.TestCase):
    """The guard, run over a scratch tree seeded with the real scope targets."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.files: list[str] = []
        for pattern in (p for ps in cc.SCOPES.values() for p in ps):
            stem = pattern.replace("**/", "").replace("**", "f").replace("*", "x")
            self.add(stem if "." in os.path.basename(stem) else stem + ".rs")
        self.add("docs/adr/0001-a.md", "prose\n")
        self.add("misc/notes.md", "prose\n")

    def add(self, rel: str, text: str = "x\n") -> None:
        _write(self.root, rel, text)
        self.files.append(rel)

    def errors(self, walkers: dict[str, object] | None = None) -> list[str]:
        return cc.guard(self.root, self.files, {} if walkers is None else walkers)

    def assert_walker_refused(self, walkers: dict[str, object], fragment: str) -> None:
        errors = self.errors(walkers)
        self.assertTrue(any(fragment in e for e in errors), errors)

    def seed_ci(
        self,
        job: str,
        header: str,
        required: tuple[str, ...],
        steps: str = "      - name: scan\n        run: tools/scan.sh\n",
    ) -> None:
        """A `ci.yml` holding one `job` whose header lines are `header` and whose
        `steps:` body is `steps`, and a required set."""
        self.add(
            cc.CI_WORKFLOW,
            f"on: [pull_request]\njobs:\n  {job}:\n{header}    runs-on: x\n    steps:\n"
            "      - uses: actions/checkout@0\n" + steps,
        )
        self.add(cc.REQUIRED_SET, json.dumps([{"context": c} for c in required]))

    def assert_refused(self, fragment: str) -> None:
        errors = self.errors()
        self.assertTrue(any(fragment in e for e in errors), errors)

    def test_clean_tree_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_real_tree_passes(self) -> None:
        self.assertEqual(cc.guard(REPO, cc.tracked_files(REPO)), [])

    def test_crate_under_prose_is_refused(self) -> None:
        self.add("misc/tool/Cargo.toml", "[package]\n")
        self.assert_refused("crate 'misc/tool'")

    def test_include_str_into_prose_is_refused(self) -> None:
        self.add("src/a/src/lib.rs", 'const T: &str = include_str!("../../../misc/notes.md");\n')
        self.assert_refused("includes 'misc/notes.md'")

    def test_manifest_dir_include_into_prose_is_refused(self) -> None:
        self.add("src/a/Cargo.toml", "[package]\n")
        self.add(
            "src/a/src/lib.rs",
            'static D: Dir = include_dir!("$CARGO_MANIFEST_DIR/../../docs/adr");\n',
        )
        self.assert_refused("includes 'docs/adr'")

    def test_concat_manifest_dir_include_into_prose_is_refused(self) -> None:
        self.add("src/a/Cargo.toml", "[package]\n")
        self.add(
            "src/a/src/lib.rs",
            'const T: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CONTRIBUTING.md"));\n',
        )
        self.assert_refused("includes 'CONTRIBUTING.md'")

    def test_drift_check_over_prose_is_refused(self) -> None:
        self.add(".github/workflows/w.yml", "      - run: tools/scripts/generated-unchanged.sh docs/adr/\n")
        self.assert_refused("drift check reads 'docs/adr/'")

    def test_drift_check_over_a_prose_ancestor_is_refused_in_every_spelling(self) -> None:
        for line in (
            "      - run: tools/scripts/generated-unchanged.sh docs/\n",
            "      - run: ./tools/scripts/generated-unchanged.sh docs/reference/x.md ./docs\n",
            "        - 'tools/scripts/generated-unchanged.sh \"docs/\"'\n",
            "  bash -c 'tools/scripts/generated-unchanged.sh docs/'\n",
            "      - run: git --no-pager diff --exit-code -- docs/\n",
            "      - run: git -C . diff --quiet docs/\n",
            "      - run: git diff-index --quiet HEAD -- docs\n",
        ):
            with self.subTest(line=line):
                self.add(".github/workflows/w.yml", line)
                self.assert_refused("drift check reads")

    def test_drift_check_off_prose_passes(self) -> None:
        self.add(".github/workflows/w.yml", "      - run: tools/scripts/generated-unchanged.sh docs/reference/x.md\n")
        self.assertEqual(self.errors(), [])

    def test_script_naming_prose_is_refused(self) -> None:
        self.add("tools/read.sh", "cat LICENSE\n")
        self.assert_refused("names PROSE entry 'LICENSE'")

    def test_commented_mention_is_not_a_reader(self) -> None:
        self.add("tools/read.sh", "# see LICENSE\n")
        self.assertEqual(self.errors(), [])

    def test_non_prose_file_type_under_prose_dir_is_refused(self) -> None:
        self.add("misc/gen.py", "print(1)\n")
        self.assert_refused("'misc/gen.py' under PROSE")

    def test_dead_scope_pattern_is_refused(self) -> None:
        with mock.patch.dict(cc.SCOPES, {"emit": ("src/nowhere/**",)}):
            self.assert_refused("pattern 'src/nowhere/**' matches no tracked file")

    def test_scope_pattern_outside_scoped_roots_is_refused(self) -> None:
        with mock.patch.dict(cc.SCOPES, {"emit": ("tools/**",)}):
            self.assert_refused("pattern 'tools/**' lies outside SCOPED_ROOTS")

    def test_ci_consumed_path_in_prose_is_refused(self) -> None:
        with mock.patch.object(cc, "PROSE_FILES", cc.PROSE_FILES | {"README.md"}):
            self.assert_refused("CI-consumed path 'README.md'")

    def test_ci_consumed_dir_in_prose_is_refused(self) -> None:
        with mock.patch.object(cc, "PROSE_DIRS", (*cc.PROSE_DIRS, "tools/")):
            self.assert_refused("CI-consumed path 'tools/'")

    def test_undeclared_ls_files_walker_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files -z | xargs cat\n")
        self.assert_walker_refused({}, "tools/scan.sh: walks a tree but has no row")

    def test_undeclared_read_dir_of_docs_refused(self) -> None:
        self.add("src/a/tests/t.rs", 'let d = std::fs::read_dir(manifest_dir!().join("..").join("docs"));\n')
        self.assert_walker_refused({}, "src/a/tests/t.rs: walks a tree but has no row")

    def test_undecodable_walker_is_still_detected(self) -> None:
        self.add("tools/scan.sh")
        with open(os.path.join(self.root, "tools/scan.sh"), "wb") as fh:
            fh.write(b"\xff\xfe git ls-files\n")
        self.assert_walker_refused({}, "tools/scan.sh: walks a tree but has no row")

    def test_file_naming_a_helper_ident_must_be_declared(self) -> None:
        self.add("tools/lib/h.sh", "list_tree() { git ls-files -z; }\n")
        self.add("tools/caller.sh", "list_tree out\n")
        walkers = {"tools/lib/h.sh": cc.tree_walkers.Helper(("list_tree",))}
        self.assert_walker_refused(walkers, "tools/caller.sh: calls walk helper 'list_tree'")
        walkers["tools/caller.sh"] = cc.tree_walkers.Bounded(("tools/",))
        self.assertEqual(self.errors(walkers), [])

    def test_stale_declaration_refused(self) -> None:
        self.assert_walker_refused(
            {"tools/gone.sh": cc.tree_walkers.NO_PROSE_READ}, "stale row 'tools/gone.sh' — no such tracked file"
        )
        self.add("tools/quiet.sh", "echo hi\n")
        self.assert_walker_refused(
            {"tools/quiet.sh": cc.tree_walkers.NO_PROSE_READ}, "stale row 'tools/quiet.sh' — it no longer walks a tree"
        )

    def test_always_run_job_with_if_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        self.seed_ci("guard", "    name: guard\n    if: needs.changes.outputs.code == 'true'\n", ("guard",))
        walkers = {"tools/scan.sh": cc.tree_walkers.AlwaysRun("guard")}
        self.assert_walker_refused(walkers, "AlwaysRun job 'guard' carries `if:` — a change can skip it")

    def test_always_run_job_that_can_be_skipped_or_masked_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        walkers = {"tools/scan.sh": cc.tree_walkers.AlwaysRun("guard")}
        for key, line in (
            ("needs", "    needs: changes\n"),
            ("needs", "    needs: [changes]\n"),
            ("continue-on-error", "    continue-on-error: true\n"),
            ("defaults", "    defaults:\n      run:\n        working-directory: x\n"),
        ):
            with self.subTest(key=key, line=line):
                self.seed_ci("guard", "    name: guard\n" + line, ("guard",))
                self.assert_walker_refused(walkers, f"AlwaysRun job 'guard' carries `{key}:`")

    def test_always_run_file_no_plain_step_runs_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        self.add("tools/other.sh", "echo\n")
        walkers = {"tools/scan.sh": cc.tree_walkers.AlwaysRun("guard")}
        refusal = "AlwaysRun job 'guard' has no unconditional, unmasked step that runs it"
        for steps in (
            "      - run: tools/other.sh\n",
            "      - run: tools/scan.sh.bak\n",
            "      - if: github.event_name == 'push'\n        run: tools/scan.sh\n",
            "      - continue-on-error: true\n        run: tools/scan.sh\n",
            "      - working-directory: x\n        run: tools/scan.sh\n",
            "      - run: tools/scan.sh || true\n",
            "      - run: tools/scan.sh | tee log\n",
            "      - run: tools/scan.sh; exit 0\n",
            "      - run: |\n          set +e\n          tools/scan.sh\n",
            "      - name: tools/scan.sh\n        uses: a/b@0\n",
        ):
            with self.subTest(steps=steps):
                self.seed_ci("guard", "    name: guard\n", ("guard",), steps)
                self.assert_walker_refused(walkers, refusal)

    def test_always_run_python_reach_is_traced_through_imports(self) -> None:
        self.add("tools/ci/scan.py", "import subprocess\nsubprocess.run(['git', 'ls-files'])\n")
        self.add("tools/ci/entry.py", "import os\n")
        walkers = {"tools/ci/scan.py": cc.tree_walkers.AlwaysRun("guard")}
        self.seed_ci("guard", "    name: guard\n", ("guard",), "      - run: python3 tools/ci/entry.py -v\n")
        self.assert_walker_refused(walkers, "has no unconditional, unmasked step that runs it")
        for importer in ("import scan  # noqa\n", "from scan import x\n", "import os, scan as s\n"):
            with self.subTest(importer=importer):
                self.add("tools/ci/entry.py", importer)
                self.assertEqual(self.errors(walkers), [])

    def test_undeclared_manifest_dir_read_dir_refused(self) -> None:
        self.add("src/a/tests/t.rs", 'let d = std::fs::read_dir(e2e_support::manifest_dir!().join("src"));\n')
        self.assert_walker_refused({}, "src/a/tests/t.rs: walks a tree but has no row")

    def test_undeclared_iterdir_and_listdir_refused(self) -> None:
        for body in ("for p in repo_root.iterdir():\n", "for n in os.listdir(repo_root):\n"):
            with self.subTest(body=body):
                self.add("tools/scan.py", body)
                self.assert_walker_refused({}, "tools/scan.py: walks a tree but has no row")

    def test_suffixless_shebang_script_is_scanned(self) -> None:
        self.add("tools/run", "#!/bin/sh\ngit ls-files -z\n")
        self.assert_walker_refused({}, "tools/run: walks a tree but has no row")
        self.add("tools/run", "#!/bin/sh\ncat LICENSE\n")
        self.assert_refused("tools/run:2: names PROSE entry 'LICENSE'")

    def test_undecodable_file_naming_prose_is_refused(self) -> None:
        self.add("tools/scan.sh")
        with open(os.path.join(self.root, "tools/scan.sh"), "wb") as fh:
            fh.write(b"\xff\xfe\ncat LICENSE\n")
        self.assert_refused("tools/scan.sh:2: names PROSE entry 'LICENSE'")

    def test_unreadable_tracked_file_is_refused(self) -> None:
        self.files.append("tools/gone.sh")
        self.assert_refused("tools/gone.sh: unreadable for the PROSE literal scan")

    def test_declared_path_covering_no_tracked_file_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        for decl in (
            cc.tree_walkers.Bounded(("tools/", "tools/nope/")),
            cc.tree_walkers.Bounded(("tools/" "src/",)),
            cc.tree_walkers.Gated(reads=("tools/scan.sh.old",), skips=()),
        ):
            with self.subTest(decl=decl):
                self.assert_walker_refused({"tools/scan.sh": decl}, "covers no tracked file — a misspelt root")

    def test_always_run_job_absent_from_required_set_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        self.seed_ci("guard", "    name: guard\n", ("other",))
        walkers = {"tools/scan.sh": cc.tree_walkers.AlwaysRun("guard")}
        self.assert_walker_refused(walkers, f"AlwaysRun job 'guard' is not in {cc.REQUIRED_SET}")
        self.assert_walker_refused({"tools/scan.sh": cc.tree_walkers.AlwaysRun("absent")}, "is not a")

    def test_unconditional_required_always_run_job_passes(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        self.seed_ci("guard", "    name: guard\n", ("guard",))
        self.assertEqual(self.errors({"tools/scan.sh": cc.tree_walkers.AlwaysRun("guard")}), [])

    def test_gated_reads_overlapping_tracked_prose_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        for reads in (("docs/",), (cc.tree_walkers.WHOLE_TREE,), ("misc/notes.md",)):
            with self.subTest(reads=reads):
                walkers = {"tools/scan.sh": cc.tree_walkers.Gated(reads=reads, skips=())}
                self.assert_walker_refused(walkers, "Gated reads cover tracked PROSE path")
        skipped = {"tools/scan.sh": cc.tree_walkers.Gated(reads=(cc.tree_walkers.WHOLE_TREE,), skips=cc.tree_walkers.ALL_PROSE)}
        self.assertEqual(self.errors(skipped), [])

    def test_bounded_root_that_is_a_prose_ancestor_refused(self) -> None:
        self.add("tools/scan.sh", "git ls-files\n")
        for root in ("docs/", "misc/", "docs/adr/x/", cc.tree_walkers.WHOLE_TREE):
            with self.subTest(root=root):
                walkers = {"tools/scan.sh": cc.tree_walkers.Bounded((root,))}
                self.assert_walker_refused(walkers, f"Bounded root {root!r} overlaps PROSE")

    def test_is_prose_false_for_a_gated_read_path(self) -> None:
        path = "docs/adr/0001-a.md"
        self.assertTrue(cc.is_prose(path))
        with mock.patch.dict(cc.tree_walkers.WALKERS, {"tools/x.sh": cc.tree_walkers.Gated(("docs/",), ())}):
            self.assertFalse(cc.is_prose(path))
        with mock.patch.dict(
            cc.tree_walkers.WALKERS, {"tools/x.sh": cc.tree_walkers.Gated(("docs/",), cc.tree_walkers.DOCS_HISTORY)}
        ):
            self.assertTrue(cc.is_prose(path))

    def test_all_prose_line_must_be_the_one_binding_rust_reads(self) -> None:
        value = ("LICENSE", "misc/")
        self.assertEqual(cc.all_prose_line_errors('ALL_PROSE = ("LICENSE", "misc/")  # x\n', value), [])
        for text in (
            "",
            'ALL_PROSE = ("LICENSE", "misc/")\nALL_PROSE = ("LICENSE",)\n',
            'ALL_PROSE = ("LICENSE",)\nif True:\n    pass\n',
            'ALL_PROSE: tuple[str, ...] = ("LICENSE", "misc/")\n',
            'ALL_PROSE = (\n    "LICENSE", "misc/")\n',
            "ALL_PROSE = (LICENSE)\n",
        ):
            with self.subTest(text=text):
                self.assertNotEqual(cc.all_prose_line_errors(text, value), [])

    def test_tree_walkers_is_a_self_file(self) -> None:
        self.assertIn(cc.WALKER_INVENTORY, cc.SELF_FILES)

    def test_tracked_ignored_misc_path_refused(self) -> None:
        with open(os.path.join(REPO, ".gitignore"), encoding="utf-8") as fh:
            ignore = fh.read()
        probe = [e for e in cc.prose_entries() if e.endswith("/")]
        ignored_dirs = [e for e in probe if any(line.strip() == "/" + e.rstrip("/") for line in ignore.splitlines())]
        self.assertTrue(ignored_dirs, "the real .gitignore ignores a PROSE directory")
        check = subprocess.run(
            ["git", "-C", REPO, "check-ignore", "-q", "--no-index", ignored_dirs[0] + "x.md"], check=False
        )
        self.assertEqual(check.returncode, 0)
        with tempfile.TemporaryDirectory() as root:
            _git(root, "init", "-q")
            _write(root, ".gitignore", ignore)
            _write(root, "src/a.rs")
            _git(root, "add", ".gitignore", "src/a.rs")
            guard = os.path.join(HERE, "artifact-guard.sh")
            ok = subprocess.run(["bash", guard], cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            _write(root, ignored_dirs[0] + "x.md")
            _git(root, "add", "-f", ignored_dirs[0] + "x.md")
            bad = subprocess.run(["bash", guard], cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(bad.returncode, 1, bad.stderr)
            self.assertIn(ignored_dirs[0] + "x.md", bad.stderr)

    def test_foreign_path_filter_is_refused(self) -> None:
        self.add(".github/workflows/w.yml", "      - uses: dorny/paths-filter@v3\n")
        self.assert_refused("path filter outside change_class.py")


sys.path.insert(0, HERE)
import local_gate  # noqa: E402
import relevance  # noqa: E402
import release_only  # noqa: E402

# One row per change shape: the paths, the contexts it must force (each with
# the producing jobs that must be among its forcing jobs), and the contexts it
# must not force. `ALL` forces every `gate` context of the manifest.
ALL = "all"
CODE_CONTEXTS = ("clippy", "test", "e2e-all", "registry-admission", "seal-slice")
RELEVANCE_CASES: tuple[tuple[str, tuple[str, ...], dict[str, tuple[str, ...]] | str, tuple[str, ...]], ...] = (
    ("jail/sandbox", ("src/compiler/sandbox/src/lib.rs",), {"e2e-all": ("linux-x64-tier2",)}, ()),
    ("browser runtime", ("src/runtime/rust/src/browser_open.rs",), {"e2e-all": ("browser-e2e",)}, ()),
    ("registry", ("src/ipe-cli/src/registry.rs",), {"registry-admission": ("registry-admission-run",)}, ()),
    ("prose only", ("CONTRIBUTING.md", "docs/adr/0999-x.md"), {}, CODE_CONTEXTS),
    (
        "CLI change with its regenerated reference page",
        ("src/ipe-cli/src/commands.rs", "src/ipe-cli/help/clean.md", "docs/reference/cli.md"),
        {},
        ("runtime-feature-combos", "runtime-full-features", "wasm-floor"),
    ),
    (
        "runtime change with a reference page",
        ("src/runtime/rust/src/lib.rs", "docs/reference/cli.md"),
        {
            "runtime-feature-combos": ("runtime-feature-combos-run",),
            "runtime-full-features": ("runtime-full-features-run",),
        },
        (),
    ),
    ("unknown path", ("brand-new-dir/thing.txt",), ALL, ()),
    ("empty diff", (), ALL, ()),
)


def _gate_contexts(entries: list[dict]) -> frozenset[str]:
    return frozenset(g.context for g in relevance.gates(entries))


class RelevanceCasesTest(unittest.TestCase):
    """The shared case table, read through the live workflows and manifest."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.entries = local_gate.load_manifest_entries()

    def test_each_case_forces_what_it_must_and_nothing_it_must_not(self) -> None:
        every = _gate_contexts(self.entries)
        for name, paths, must, must_not in RELEVANCE_CASES:
            with self.subTest(case=name):
                rel = relevance.decide(paths, self.entries)
                if must == ALL:
                    self.assertEqual(rel.forced(), every)
                    continue
                for ctx, jobs in must.items():
                    v = rel.verdict(ctx)
                    self.assertIsNotNone(v, ctx)
                    self.assertTrue(v.forced, ctx)
                    for job in jobs:
                        self.assertIn(job, v.job_ids, ctx)
                for ctx in must_not:
                    self.assertIsNotNone(rel.verdict(ctx), ctx)
                    self.assertNotIn(ctx, rel.forced())

    def test_ci_classifier_and_relevance_agree_on_every_case(self) -> None:
        """The verdicts `change_class.classify` writes in CI, fed through the
        workflows' conditions, force exactly what `decide` forces from the
        paths alone."""
        for name, paths, _, _ in RELEVANCE_CASES:
            with self.subTest(case=name):
                repo = PrRepo(dict.fromkeys(paths, "changed\n"))
                self.addCleanup(repo.close)
                ci = cc.classify(repo.root, repo.env(), ALL_SCOPES)
                self.assertEqual(
                    relevance.decide(paths, self.entries, scope_verdicts=ci).verdicts,
                    relevance.decide(paths, self.entries).verdicts,
                )


CHANGES_JOB = """\
  changes:
    runs-on: ubuntu-latest
    outputs:
      code: ${{ steps.classify.outputs.code != 'false' }}
    steps:
      - id: classify
        run: python3 .github/ci/change_class.py --code
        env:
          EVENT_NAME: ${{ github.event_name }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          MERGE_GROUP_BASE_SHA: ${{ github.event.merge_group.base_sha }}
"""


class RelevanceRefusalsTest(unittest.TestCase):
    """Every condition `relevance.py` cannot prove skips is forced."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.gh = tmp.name
        os.makedirs(os.path.join(self.gh, "workflows"))

    def forced(self, job_if: str | None, paths: tuple[str, ...], on: str = "[pull_request, merge_group]",
               changes: str = CHANGES_JOB, producer: str = "w.yml", context: str = "j",
               needs: str | None = "changes", aggregates: object = None) -> bool:
        cond = "" if job_if is None else f"    if: {job_if}\n"
        need = "" if needs is None else f"    needs: {needs}\n"
        with open(os.path.join(self.gh, "workflows", "w.yml"), "w") as fh:
            fh.write(f"on: {on}\njobs:\n{changes}  j:\n{need}{cond}    runs-on: ubuntu-latest\n"
                     "    steps:\n      - run: true\n")
        entry: dict[str, object] = {"context": context, "disposition": "gate", "producer": producer}
        if aggregates is not None:
            entry["aggregates"] = aggregates
        return context in relevance.decide(paths, [entry], github_dir=self.gh).forced()

    PROSE = ("CONTRIBUTING.md",)

    CODE_IF = "needs.changes.outputs.code == 'true'"

    def test_scope_condition_skips_only_on_a_prose_only_diff(self) -> None:
        self.assertFalse(self.forced(self.CODE_IF, ("CONTRIBUTING.md",)))
        self.assertTrue(self.forced(self.CODE_IF, ("src/ipe-cli/src/main.rs",)))

    def test_empty_diff_is_forced(self) -> None:
        self.assertTrue(self.forced(self.CODE_IF, ()))

    def test_unparseable_condition_is_forced(self) -> None:
        self.assertTrue(self.forced("${{ ((needs.changes.outputs.code }}", ("CONTRIBUTING.md",)))

    def test_text_around_the_expression_is_forced(self) -> None:
        self.assertTrue(self.forced("x ${{ false }}", ("CONTRIBUTING.md",)))
        self.assertFalse(self.forced("${{ false }}", ("CONTRIBUTING.md",)))

    def test_unmodelled_function_is_forced(self) -> None:
        self.assertTrue(self.forced("contains(github.event.head_commit.message, 'x')", ("CONTRIBUTING.md",)))

    def test_missing_output_is_forced(self) -> None:
        self.assertTrue(self.forced("needs.changes.outputs.nope == 'true'", ("CONTRIBUTING.md",)))

    def test_unknown_step_is_forced(self) -> None:
        changes = CHANGES_JOB.replace("python3 .github/ci/change_class.py --code", "python3 other.py --code")
        self.assertTrue(self.forced(self.CODE_IF, ("CONTRIBUTING.md",), changes=changes))

    def test_conditional_classifier_step_is_forced(self) -> None:
        changes = CHANGES_JOB.replace("      - id: classify\n", "      - id: classify\n        if: always()\n")
        self.assertTrue(self.forced(self.CODE_IF, ("CONTRIBUTING.md",), changes=changes))

    def test_unloadable_producer_is_forced(self) -> None:
        self.assertTrue(self.forced(self.CODE_IF, ("CONTRIBUTING.md",), producer="missing.yml"))

    def test_context_with_no_producing_job_is_forced(self) -> None:
        self.assertTrue(self.forced(self.CODE_IF, ("CONTRIBUTING.md",), context="nobody"))

    def test_unreadable_trigger_runs_on_every_pre_merge_event(self) -> None:
        self.assertTrue(self.forced(None, ("CONTRIBUTING.md",), on="7"))

    def test_post_merge_only_workflow_is_not_forced(self) -> None:
        for on in ("{push: {branches: [main]}}", "[schedule, workflow_dispatch]", "{push: {branches: [main]}, release: {}}"):
            with self.subTest(on=on):
                self.assertFalse(self.forced(None, ("src/ipe-cli/src/main.rs",), on=on))

    def test_push_reaching_a_pr_branch_is_forced(self) -> None:
        # A push to the PR's own branch reports its checks on the PR head.
        for on in ("[push]", "{push: {branches: ['**']}}", "{push: {branches-ignore: [gh-pages]}}",
                   "{push: {branches: [main, 'fix/*']}}"):
            with self.subTest(on=on):
                self.assertTrue(self.forced(None, self.PROSE, on=on))

    def test_other_trigger_is_forced(self) -> None:
        for on in ("[workflow_run]", "[pull_request_review]", "{workflow_call: {}}"):
            with self.subTest(on=on):
                self.assertTrue(self.forced(None, self.PROSE, on=on))

    def test_classifier_on_a_non_diff_event_runs_every_scope(self) -> None:
        # `change_class.read_diff` reads no diff on `pull_request_target`.
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, on="[pull_request_target]"))
        self.assertFalse(self.forced(self.CODE_IF, self.PROSE, on="[merge_group]"))

    def test_classifier_without_its_event_env_runs_every_scope(self) -> None:
        no_event = CHANGES_JOB.replace("          EVENT_NAME: ${{ github.event_name }}\n", "")
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, changes=no_event))

    def test_classifier_without_its_diff_base_runs_every_scope(self) -> None:
        for line, on in (("          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n", "[pull_request]"),
                         ("          MERGE_GROUP_BASE_SHA: ${{ github.event.merge_group.base_sha }}\n", "[merge_group]")):
            with self.subTest(on=on):
                self.assertTrue(self.forced(self.CODE_IF, self.PROSE, changes=CHANGES_JOB.replace(line, ""), on=on))

    def test_classifier_reading_another_event_or_base_is_forced(self) -> None:
        pinned = CHANGES_JOB.replace("EVENT_NAME: ${{ github.event_name }}", "EVENT_NAME: pull_request")
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, changes=pinned))
        other_base = CHANGES_JOB.replace("${{ github.event.merge_group.base_sha }}", "${{ github.sha }}")
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, changes=other_base, on="[merge_group]"))

    def test_classifier_in_another_directory_is_forced(self) -> None:
        moved = CHANGES_JOB.replace("        run: python3", "        working-directory: sub\n        run: python3")
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, changes=moved))
        shelled = CHANGES_JOB.replace("        run: python3", "        shell: pwsh\n        run: python3")
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, changes=shelled))

    def test_success_is_unknown_wherever_it_could_skip(self) -> None:
        # `success()` is false once a needed job fails: `!success()` runs then.
        self.assertTrue(self.forced("${{ !success() }}", self.PROSE))
        self.assertTrue(self.forced("success() == false", self.PROSE))
        self.assertTrue(self.forced("${{ !(success() && needs.changes.outputs.code == 'true') }}", self.PROSE))
        self.assertFalse(self.forced(f"success() && {self.CODE_IF}", self.PROSE))
        self.assertFalse(self.forced("${{ !always() }}", ("src/ipe-cli/src/main.rs",)))

    def test_output_of_a_job_not_needed_is_forced(self) -> None:
        # CI reads `needs.X` of a job `X` not in `needs` as empty.
        self.assertTrue(self.forced(self.CODE_IF.replace("== 'true'", "!= ''"), self.PROSE, needs=None))
        self.assertTrue(self.forced("needs.changes.outputs.code != 'false'", self.PROSE, needs="[]"))

    def test_aggregate_no_job_produces_is_forced(self) -> None:
        self.assertFalse(self.forced(self.CODE_IF, self.PROSE, aggregates=["j"]))
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, aggregates=["j", "ghost"]))

    def test_malformed_manifest_entry_is_forced(self) -> None:
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, aggregates="j"))
        self.assertTrue(self.forced(self.CODE_IF, self.PROSE, aggregates=["j", 7]))

    def test_release_only_output_is_unknown_while_the_change_may_qualify(self) -> None:
        manifest = release_only.MANIFEST
        self.assertTrue(release_only.may_qualify("pull_request", (manifest, "Cargo.lock")))
        self.assertFalse(release_only.may_qualify("merge_group", (manifest, "Cargo.lock")))
        self.assertFalse(release_only.may_qualify("pull_request", ("Cargo.lock",)))
        self.assertFalse(release_only.may_qualify("pull_request", (manifest, "src/lib.rs")))


if __name__ == "__main__":
    unittest.main()
