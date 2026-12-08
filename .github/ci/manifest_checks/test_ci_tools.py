"""Refusal proofs for the CI tools and actions the checks read: the SSOT
publishers, the composite actions' scripts and the env helper."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
import strict_yaml
from manifest_checks import phase_routing
from manifest_checks import shared as shared_mod
from manifest_checks.testkit import (
    verifier_sources,
    HERE,
    _ENV_MAIN_ONLY,
    _PAIR_A,
    _POLICIES_MAIN,
    _RS_A,
    _RT_REPO,
    _phase_verdict_script,
    _pr_rule,
    _queue_pin,
    _queue_rule,
    _ruleset,
    _status_rule,
    _with_rules,
    _write,
    crs_put_keys,
)


class TestSsotOutputTools(unittest.TestCase):
    """The SSOT-publishing tools fail closed on a malformed SSOT: exit 1 and
    write no output, so a consumer keeps its fail-safe default."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.dir = self._tmpdir.name
        for name in ("deterministic_checks_output.py", "check_required_set.py", "strict_yaml.py", "gha_expr.py", "trust_roots.py"):
            with open(os.path.join(HERE, name), encoding="utf-8") as src:
                _write(os.path.join(self.dir, name), src.read())
        self.output = os.path.join(self.dir, "github-output")

    def put(self, name: str, content: bytes | None) -> None:
        path = os.path.join(self.dir, name)
        if content is None:
            if os.path.exists(path):
                os.remove(path)
            return
        with open(path, "wb") as f:
            f.write(content)

    def run_tool(self, name: str, *args: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        import subprocess

        open(self.output, "w").close()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_OUTPUT": self.output, **(env or {})}
        proc = subprocess.run(
            [sys.executable, os.path.join(self.dir, name), *args],
            env=env, capture_output=True, text=True, check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def assertFailsClosed(self, name: str, *args: str, env: dict[str, str] | None = None) -> str:
        rc, stdout, stderr = self.run_tool(name, *args, env=env)
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        # A refusal, not a crash that happens to exit 1.
        self.assertNotIn("Traceback", stderr)
        self.assertNotEqual(stderr, "")
        with open(self.output, encoding="utf-8") as f:
            self.assertEqual(f.read(), "")
        return stderr

    def test_deterministic_checks_output_publishes_a_valid_ssot(self) -> None:
        self.put("deterministic-checks.json", b'{"checks": [{"context": "c", "step": "s"}]}')
        rc, _, _ = self.run_tool("deterministic_checks_output.py")
        self.assertEqual(rc, 0)
        with open(self.output, encoding="utf-8") as f:
            self.assertEqual(f.read(), 'checks=[{"context":"c","step":"s"}]\n')

    def test_deterministic_checks_output_refuses_a_malformed_ssot(self) -> None:
        for content in (
            None, b"", b"{", b"\xff\xfe", b"[]", b'{"checks": []}', b'{"checks": {}}',
            b'{"checks": [1]}', b'{"checks": [{"context": 1, "step": "s"}]}',
            b'{"checks": [{"context": "c"}]}', b'{"checks": [{"context": "c", "step": "s", "x": 1}]}',
        ):
            with self.subTest(content=content):
                self.put("deterministic-checks.json", content)
                self.assertFailsClosed("deterministic_checks_output.py")

    def test_check_required_set_passes_a_matching_pair(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        self.assertEqual(self.run_tool("check_required_set.py")[0], 0)

    def test_check_required_set_refuses_a_malformed_manifest(self) -> None:
        self.put("required-set.json", _RS_A)
        for content in (
            None, b"", b"\xff\xfe", b"[]", b"checks: 5\n", b"checks:\n- 5\n", b"checks:\n- context: a\n",
            b"checks:\n- context: 1\n  disposition: gate\n", b"checks: [\n", b"checks: []\nchecks: []\n",
            b"checks:\n- context: a\n  disposition: gate\n  integration_id: 15368\n",
            b"checks:\n- context: a\n  disposition: gate\n- context: x\n  disposition: gate-external\n",
            b"checks:\n- context: a\n  disposition: gate\n- context: x\n  disposition: gate-external\n  integration_id: 0\n",
            b"checks:\n- context: a\n  disposition: gate\n- context: a\n  disposition: gate-external\n  integration_id: 7\n",
        ):
            with self.subTest(content=content):
                self.put("check-manifest.yml", content)
                self.assertFailsClosed("check_required_set.py")

    def test_check_required_set_refuses_a_malformed_required_set(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        for content in (
            None, b"", b"{", b"\xff\xfe", b"{}", b"[1]", b'"a"', b'["a"]', b'[{"context": "a"}]',
            b'[{"context": "a", "integration_id": "15368"}]', b'[{"context": "a", "integration_id": true}]',
            b'[{"context": "a", "integration_id": 15368, "app": 1}]', b'[{"context": "a", "integration_id": 1}]',
            b'[{"context": "a", "integration_id": 15368}, {"context": "a", "integration_id": 15368}]',
            b'[{"context": "a", "integration_id": 15368}, {"context": "b", "integration_id": 15368}]', b"[]",
        ):
            with self.subTest(content=content):
                self.put("required-set.json", content)
                self.assertFailsClosed("check_required_set.py")


    def test_check_required_set_matches_a_live_ruleset(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        self.put("rs.json", json.dumps(_ruleset()).encode())
        rc, stdout, _ = self.run_tool("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))
        self.assertEqual(rc, 0)
        self.assertIn("ruleset 22326541 match", stdout)
        # The viewer-dependent keys are pinned when present, not required.
        bare = {k: v for k, v in _ruleset().items() if k not in ("source_type", "current_user_can_bypass")}
        self.put("rs.json", json.dumps(bare).encode())
        self.assertEqual(self.run_tool("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))[0], 0)

    def test_check_required_set_refuses_a_drifted_live_ruleset(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)

        def checks(*items: dict) -> dict:
            return _ruleset(checks=list(items))

        rsc = _status_rule([])
        without_queue = _with_rules(("merge_queue", None))
        # Derived from the pin, so raising the pin never turns a drift into
        # the pinned value itself.
        build_pin = _queue_pin("max_entries_to_build")
        self.assertIsInstance(build_pin, int)
        for label, rs in (
            ("missing context", checks()),
            ("extra context", checks(_PAIR_A, {"context": "b", "integration_id": 15368})),
            ("no integration", checks({"context": "a"})),
            ("other integration", checks({"context": "a", "integration_id": 1})),
            ("null integration", checks({"context": "a", "integration_id": None})),
            ("repeated context", checks(_PAIR_A, _PAIR_A)),
            ("disabled", _ruleset(enforcement="disabled")),
            ("evaluate", _ruleset(enforcement="evaluate")),
            ("tag target", _ruleset(target="tag")),
            ("other ruleset", _ruleset(id=1)),
            ("not the default branch", _ruleset(conditions={"ref_name": {"include": ["refs/heads/x"], "exclude": []}})),
            ("excludes a ref", _ruleset(conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": ["x"]}})),
            ("no conditions", _ruleset(conditions=None)),
            ("no status rule", _with_rules(("required_status_checks", None))),
            ("two status rules", _ruleset(rules=_ruleset()["rules"] + [rsc])),
            ("no merge queue", without_queue),
            ("no deletion rule", _with_rules(("deletion", None))),
            ("a bypass actor", _ruleset(bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])),
            ("viewer can bypass", _ruleset(current_user_can_bypass="always")),
            ("organization ruleset", _ruleset(source_type="Organization")),
            ("strict policy on", _with_rules(("required_status_checks", _status_rule(strict_required_status_checks_policy=True)))),
            ("strict policy as 0", _with_rules(("required_status_checks", _status_rule(strict_required_status_checks_policy=0)))),
            ("not enforced on create", _with_rules(("required_status_checks", _status_rule(do_not_enforce_on_create=True)))),
            ("status param unread", _with_rules(("required_status_checks", _status_rule(frob=1)))),
            ("status param missing", _with_rules(("required_status_checks", {"type": "required_status_checks", "parameters": {"required_status_checks": [_PAIR_A]}}))),
            ("head-green queue", _with_rules(("merge_queue", _queue_rule(grouping_strategy="HEADGREEN")))),
            ("queue param unread", _with_rules(("merge_queue", _queue_rule(frob=1)))),
            ("queue param mistyped", _with_rules(("merge_queue", _queue_rule(max_entries_to_build=str(build_pin))))),
            ("queue built wider", _with_rules(("merge_queue", _queue_rule(max_entries_to_build=build_pin + 1)))),
            ("queue built narrower", _with_rules(("merge_queue", _queue_rule(max_entries_to_build=build_pin - 1)))),
            ("queue timeout changed", _with_rules(("merge_queue", _queue_rule(check_response_timeout_minutes=90)))),
            ("review param unread", _with_rules(("pull_request", _pr_rule(frob=True)))),
            ("review param mistyped", _with_rules(("pull_request", _pr_rule(required_approving_review_count=True)))),
            ("review thread resolution off", _with_rules(("pull_request", _pr_rule(required_review_thread_resolution=False)))),
            ("deletion with parameters", _with_rules(("deletion", {"type": "deletion", "parameters": {}}))),
            ("unexamined rule type", _ruleset(rules=_ruleset()["rules"] + [{"type": "update"}])),
            ("untyped rule", _ruleset(rules=_ruleset()["rules"] + [{}])),
            ("unexamined top-level key", _ruleset(frob=1)),
            ("unexamined condition", _ruleset(conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}, "repository_name": {}})),
            ("unexamined ref key", _ruleset(conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": [], "x": 1}})),
            ("no bypass_actors", {k: v for k, v in _ruleset().items() if k != "bypass_actors"}),
            ("rules not a list", _ruleset(rules={})),
            ("not an object", []),
        ):
            with self.subTest(label=label):
                self.put("rs.json", json.dumps(rs).encode())
                self.assertFailsClosed("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))
        for content in (None, b"", b"{"):
            with self.subTest(content=content):
                self.put("rs.json", content)
                self.assertFailsClosed("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))

    # ---- --render-put: the one ruleset PUT body ------------------------

    def _render_put(self, rs: object) -> tuple[int, str, str]:
        self.put("rs.json", json.dumps(rs).encode())
        return self.run_tool("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))

    def test_render_put_refuses_an_unparsed_live_body(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        for label, rs in (
            ("unexamined top-level key", _ruleset(frob=1)),
            ("a bypass actor", _ruleset(bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])),
            ("no bypass_actors", {k: v for k, v in _ruleset().items() if k != "bypass_actors"}),
            ("disabled", _ruleset(enforcement="disabled")),
            ("unexamined rule type", _ruleset(rules=_ruleset()["rules"] + [{"type": "update"}])),
            ("malformed pair", _ruleset(checks=[{"context": "a"}])),
            ("not an object", []),
        ):
            with self.subTest(label=label):
                self.put("rs.json", json.dumps(rs).encode())
                self.assertFailsClosed("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))
        for content in (None, b"", b"{"):
            with self.subTest(content=content):
                self.put("rs.json", content)
                self.assertFailsClosed("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))

    def test_render_put_refuses_a_required_set_off_the_manifest(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n- context: b\n  disposition: gate\n")
        for label, content in (("missing context", _RS_A), ("extra context", json.dumps(
            [{"context": c, "integration_id": 15368} for c in ("a", "b", "c")]).encode())):
            with self.subTest(label=label):
                self.put("required-set.json", content)
                self.put("rs.json", json.dumps(_ruleset()).encode())
                self.assertFailsClosed("check_required_set.py", "--render-put", os.path.join(self.dir, "rs.json"))

    def test_render_put_applies_the_required_set_to_a_drifted_body(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n- context: b\n  disposition: gate\n")
        want = [{"context": "a", "integration_id": 15368}, {"context": "b", "integration_id": 15368}]
        self.put("required-set.json", json.dumps(want).encode())
        for label, live in (
            ("missing context", [_PAIR_A]),
            ("extra context", [*want, {"context": "z", "integration_id": 15368}]),
            ("other integration", [{"context": "a", "integration_id": 1}]),
            ("already applied", want),
        ):
            with self.subTest(label=label):
                rc, stdout, stderr = self._render_put(_ruleset(checks=live))
                self.assertEqual(rc, 0, stderr)
                body = json.loads(stdout)
                self.assertEqual(tuple(body), crs_put_keys())
                status = [r for r in body["rules"] if r["type"] == "required_status_checks"]
                self.assertEqual(len(status), 1)
                self.assertEqual(status[0]["parameters"]["required_status_checks"], want)
                # Every rule but the status rule is the live one, unchanged.
                self.assertEqual([r for r in body["rules"] if r["type"] != "required_status_checks"],
                                 [r for r in _ruleset()["rules"] if r["type"] != "required_status_checks"])
                # The body, re-read as the GET returns it, passes `--live`.
                self.put("rs.json", json.dumps({**body, "id": 22326541}).encode())
                self.assertEqual(self.run_tool("check_required_set.py", "--live", os.path.join(self.dir, "rs.json"))[0], 0)

    def test_check_required_set_fetch_needs_its_environment(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        self.assertFailsClosed("check_required_set.py", "--fetch")

    def test_check_required_set_fetch_admin_needs_its_environment(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        for env in ({}, {"REPO": "o/r"}, {"REPO": "o/r", "GH_TOKEN": ""}, {"GH_TOKEN": "tok"}, {"REPO": "", "GH_TOKEN": "tok"}):
            with self.subTest(env=env):
                self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)

    def test_check_required_set_fetch_admin_never_prints_the_token(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        sentinel = "sentinel-token-3f9c"
        for token in (sentinel, f"{sentinel}\nX-Injected: 1", f"{sentinel} {sentinel}", f"{sentinel}\u00e9"):
            with self.subTest(token=token):
                # An unreachable origin: the read fails after the token is in hand.
                env = {"REPO": "o/r", "GH_TOKEN": token, "GITHUB_API_URL": "https://127.0.0.1:1"}
                stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)
                self.assertNotIn(sentinel, stderr)

    def _stub_api(self, rs: object, env: object = _ENV_MAIN_ONLY, policies: object = _POLICIES_MAIN,
                  refuse: tuple[str, ...] = ()) -> dict[str, str]:
        """Replace `trust_roots` with an `Api` whose GET returns `env` for the
        admin-read environment, `policies` for its branch policies, and `rs`
        for the ruleset; any other path is refused, and every path in
        `refuse` answers HTTP 403."""
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        bodies = {
            "environments/ruleset-admin-read": env,
            "environments/ruleset-admin-read/deployment-branch-policies": policies,
            "rulesets/22326541": rs,
        }
        bodies = {path: body for path, body in bodies.items() if path not in refuse}
        self.put("bodies.json", json.dumps({"bodies": bodies, "refuse": list(refuse)}).encode())
        self.put(
            "trust_roots.py",
            b"import json, os\n"
            b"class Refused(Exception):\n    pass\n"
            b"class HttpStatus(Refused):\n"
            b"    def __init__(self, url, status):\n"
            b"        super().__init__(f'GET {url} failed: HTTP {status}')\n"
            b"        self.status = status\n"
            b"class Api:\n"
            b"    def __init__(self, base, repo, token):\n        pass\n"
            b"    def get(self, path):\n"
            b"        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bodies.json')) as f:\n"
            b"            stub = json.load(f)\n"
            b"        bodies = stub['bodies']\n"
            b"        if path in stub['refuse']:\n"
            b"            raise HttpStatus(path, 403)\n"
            b"        if path not in bodies:\n"
            b"            raise Refused('unexpected path ' + path)\n"
            b"        return bodies[path]\n",
        )
        return {"REPO": "o/r", "GH_TOKEN": "tok"}

    def test_check_required_set_fetch_admin_admits_a_main_only_environment(self) -> None:
        rc, stdout, stderr = self.run_tool("check_required_set.py", "--fetch-admin", env=self._stub_api(_ruleset()))
        self.assertEqual(rc, 0, stderr)
        self.assertIn("ruleset 22326541 match", stdout)

    def test_check_required_set_fetch_admin_names_the_permission_an_unreadable_environment_needs(self) -> None:
        sentinel = "sentinel-token-7d2e"
        for refused in ("environments/ruleset-admin-read", "environments/ruleset-admin-read/deployment-branch-policies"):
            with self.subTest(refused=refused):
                env = {**self._stub_api(_ruleset(), refuse=(refused,)), "GH_TOKEN": sentinel}
                stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)
                self.assertIn("cannot read environment 'ruleset-admin-read' (HTTP 403)", stderr)
                self.assertIn("Actions: read", stderr)
                self.assertIn("rate limit", stderr)
                self.assertIn("RECONCILIATION.md", stderr)
                self.assertNotIn(sentinel, stderr)

    def test_check_required_set_fetch_admin_refuses_an_environment_not_confined_to_main(self) -> None:
        def env_with(policy: object, name: str = "ruleset-admin-read", **extra: object) -> dict:
            return {"name": name, "can_admins_bypass": False, "deployment_branch_policy": policy, **extra}

        def policies(*items: dict, total: int | None = None) -> dict:
            return {"total_count": len(items) if total is None else total, "branch_policies": list(items)}

        main = {"name": "main", "type": "branch"}
        custom = {"protected_branches": False, "custom_branch_policies": True}
        cases = (
            # No environment, or another one.
            (None, None),
            ([], None),
            (env_with(custom, name="prod"), _POLICIES_MAIN),
            # Administrators may bypass the branch policy, or the flag is not the bool `False`.
            (env_with(custom, can_admins_bypass=True), _POLICIES_MAIN),
            (env_with(custom, can_admins_bypass=None), _POLICIES_MAIN),
            (env_with(custom, can_admins_bypass=0), _POLICIES_MAIN),
            (env_with(custom, can_admins_bypass="false"), _POLICIES_MAIN),
            ({"name": "ruleset-admin-read", "deployment_branch_policy": custom}, _POLICIES_MAIN),
            # Every branch may deploy.
            (env_with(None), None),
            (env_with("all"), None),
            # Protected-branches mode: with no classic protection rule every
            # branch may deploy, so it is not proof of `main` alone.
            (env_with({"protected_branches": True, "custom_branch_policies": False}), None),
            (env_with({"protected_branches": True, "custom_branch_policies": False}), _POLICIES_MAIN),
            # Neither mode, or both.
            (env_with({"protected_branches": False, "custom_branch_policies": False}), None),
            (env_with({"protected_branches": True, "custom_branch_policies": True}), _POLICIES_MAIN),
            (env_with({"protected_branches": "true", "custom_branch_policies": False}), None),
            (env_with({"protected_branches": 0, "custom_branch_policies": 1}), _POLICIES_MAIN),
            # A mode field missing, or one this check does not examine.
            (env_with({"custom_branch_policies": True}), _POLICIES_MAIN),
            (env_with({"protected_branches": False}), _POLICIES_MAIN),
            (env_with({}), _POLICIES_MAIN),
            (env_with({**custom, "tag_policies": True}), _POLICIES_MAIN),
            # Custom policies other than exactly the branch `main`.
            (env_with(custom), None),
            (env_with(custom), policies()),
            (env_with(custom), policies(main, {"name": "release/*", "type": "branch"})),
            (env_with(custom), policies(main, total=2)),
            (env_with(custom), policies({"name": "*", "type": "branch"})),
            (env_with(custom), policies({"name": "main*", "type": "branch"})),
            (env_with(custom), policies({"name": "main", "type": "tag"})),
            (env_with(custom), {"total_count": 1, "branch_policies": main}),
            (env_with(custom), {"total_count": True, "branch_policies": [main]}),
            (env_with(custom), {"branch_policies": [main]}),
            (env_with(custom), [main]),
        )
        for env, pol in cases:
            with self.subTest(env=env, policies=pol):
                stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=self._stub_api(_ruleset(), env, pol))
                self.assertIn("RECONCILIATION.md", stderr)
        # The workflow-token read proves no environment: it never reads one.
        rc, _, stderr = self.run_tool("check_required_set.py", "--fetch", env=self._stub_api(_ruleset(), None, None))
        self.assertEqual(rc, 0, stderr)

    def test_check_required_set_fetch_admin_refuses_a_body_without_bypass_actors(self) -> None:
        env = self._stub_api({k: v for k, v in _ruleset().items() if k != "bypass_actors"})
        stderr = self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)
        self.assertIn("lacks bypass_actors", stderr)
        self.assertIn("Administration: read", stderr)
        # The workflow-token read cannot see the list, so it is not its proof.
        rc, _, stderr = self.run_tool("check_required_set.py", "--fetch", env=env)
        self.assertEqual(rc, 0, stderr)

    def test_check_required_set_fetch_admin_refuses_a_bypass_actor(self) -> None:
        actor = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
        env = self._stub_api(_ruleset(bypass_actors=actor))
        self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)

    def test_check_required_set_fetch_admin_refuses_a_drifted_set(self) -> None:
        env = self._stub_api(_ruleset(checks=[{"context": "b", "integration_id": 15368}]))
        self.assertFailsClosed("check_required_set.py", "--fetch-admin", env=env)

    def test_check_required_set_fetch_admin_passes_a_matching_body(self) -> None:
        env = self._stub_api(_ruleset())
        rc, stdout, stderr = self.run_tool("check_required_set.py", "--fetch-admin", env=env)
        self.assertEqual(rc, 0, stderr)
        self.assertIn("ruleset 22326541 match", stdout)

    def test_fetch_admin_is_exclusive_with_the_other_modes(self) -> None:
        self.put("check-manifest.yml", b"checks:\n- context: a\n  disposition: gate\n")
        self.put("required-set.json", _RS_A)
        for other in (("--fetch",), ("--write",), ("--live", "x")):
            with self.subTest(other=other):
                rc, stdout, _ = self.run_tool("check_required_set.py", "--fetch-admin", *other)
                self.assertNotEqual(rc, 0)
                self.assertEqual(stdout, "")

    def test_repo_admin_read_workflow_is_schedule_only(self) -> None:
        import strict_yaml

        path = os.path.join(HERE, "..", "workflows", "ruleset-admin-read.yml")
        with open(path, encoding="utf-8") as f:
            doc = strict_yaml.safe_load(f)
        on = doc.get(True, doc.get("on"))
        self.assertEqual(set(on), {"schedule"})
        (job,) = doc["jobs"].values()
        self.assertEqual(job["steps"][-1]["run"], "python3 .github/ci/check_required_set.py --fetch-admin")
        self.assertEqual(job["steps"][-1]["env"]["GH_TOKEN"], "${{ secrets.RULESET_READ_TOKEN }}")

    def test_a_non_admin_read_leaves_bypass_actors_to_the_admin_read(self) -> None:
        spec = importlib.util.spec_from_file_location("check_required_set", os.path.join(HERE, "check_required_set.py"))
        crs = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = crs
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(crs)
        unseen = {k: v for k, v in _ruleset().items() if k != "bypass_actors"}
        self.assertEqual(crs.parse_ruleset(unseen, admin_read=False).required, (("a", 15368),))
        with self.assertRaises(crs.Refused):
            crs.parse_ruleset(unseen, admin_read=True)
        actor = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
        for admin_read in (False, True):
            with self.subTest(admin_read=admin_read), self.assertRaises(crs.Refused):
                crs.parse_ruleset(_ruleset(bypass_actors=actor), admin_read=admin_read)
            with self.subTest(admin_read=admin_read, viewer="always"), self.assertRaises(crs.Refused):
                crs.parse_ruleset(_ruleset(current_user_can_bypass="always"), admin_read=admin_read)

    def _crs(self) -> object:
        spec = importlib.util.spec_from_file_location("check_required_set", os.path.join(HERE, "check_required_set.py"))
        crs = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = crs
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(crs)
        return crs

    def test_an_env_read_names_the_permission_only_for_a_token_refusal(self) -> None:
        import trust_roots as tr

        crs = self._crs()
        sentinel = "sentinel-token-9a41"
        url = "https://api.github.com/repos/o/r/environments/ruleset-admin-read"
        hinted = [tr.HttpStatus(url, code) for code in (401, 403, 404)]
        unhinted = [
            tr.HttpStatus(url, 500),
            tr.HttpStatus(url, 502),
            tr.HttpStatus(url, 422),
            tr.OffOrigin("https://evil.example/x"),
            tr.TooLarge(url, "16 bytes"),
            tr.Transport(url, ConnectionResetError("reset")),
            tr.Malformed(f"GET {url}: response is not JSON"),
        ]

        class FakeApi:
            def __init__(self, base: str, repo: str, token: str, *, fail: Exception) -> None:
                self.fail = fail

            def get(self, path: str) -> object:
                raise self.fail

        env = {"REPO": "o/r", "GH_TOKEN": sentinel}
        for fail in hinted + unhinted:
            with self.subTest(fail=fail), mock.patch.dict(os.environ, env), mock.patch.object(
                tr, "Api", lambda b, r, t, fail=fail: FakeApi(b, r, t, fail=fail)
            ):
                with self.assertRaises(crs.Refused) as cm:
                    crs.fetch_live(admin=True)
                msg = str(cm.exception)
                self.assertIn("cannot read environment 'ruleset-admin-read'", msg)
                self.assertNotIn(sentinel, msg)
                if fail in hinted:
                    self.assertIn(f"HTTP {fail.status}", msg)
                    self.assertIn("RECONCILIATION.md", msg)
                    if fail.status == 401:
                        self.assertIn("invalid or expired", msg)
                        self.assertNotIn(crs.ENV_READ_PERMISSION, msg)
                    else:
                        self.assertIn(crs.ENV_READ_PERMISSION, msg)
                        self.assertNotIn("invalid or expired", msg)
                    self.assertEqual("rate limit" in msg, fail.status == 403)
                    self.assertEqual("does not exist" in msg, fail.status == 404)
                else:
                    self.assertNotIn(crs.ENV_READ_PERMISSION, msg)
                    self.assertNotIn("RULESET_READ_TOKEN", msg)
                    self.assertIn(str(fail), msg)

    def test_the_admin_ruleset_read_needs_the_parsed_policy(self) -> None:
        crs = self._crs()
        reads: list[str] = []

        class FakeApi:
            def get(self, path: str) -> object:
                reads.append(path)
                return _ruleset()

        for proof in (None, True, "CustomMainOnly", object(), crs.CustomMainOnly):
            with self.subTest(proof=proof), self.assertRaises(crs.Refused):
                crs.read_ruleset(FakeApi(), proof)
        self.assertEqual(reads, [])
        proof = crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: _POLICIES_MAIN)
        self.assertEqual(crs.read_ruleset(FakeApi(), proof), _ruleset())
        self.assertEqual(reads, ["rulesets/22326541"])

    def test_the_env_policy_proof_is_minted_only_by_its_parse(self) -> None:
        crs = self._crs()
        with self.assertRaises(TypeError):
            crs.CustomMainOnly()  # type: ignore[call-arg]
        for key in (None, object(), True, "_KEY"):
            with self.subTest(key=key), self.assertRaises(crs.Refused):
                crs.CustomMainOnly(key=key)
        with self.assertRaises(TypeError):
            crs.CustomMainOnly(crs._KEY)
        self.assertIsInstance(crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: _POLICIES_MAIN), crs.CustomMainOnly)

    def test_a_refused_admin_ruleset_read_says_what_the_status_means(self) -> None:
        import trust_roots as tr

        crs = self._crs()
        url = "https://api.github.com/repos/o/r/rulesets/22326541"

        class FakeApi:
            def __init__(self, fail: Exception) -> None:
                self.fail = fail

            def get(self, path: str) -> object:
                raise self.fail

        proof = crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: _POLICIES_MAIN)
        for status, want, unwanted in (
            (401, "invalid or expired", crs.RULESET_READ_PERMISSION),
            (403, crs.RULESET_READ_PERMISSION, "invalid or expired"),
            (404, crs.RULESET_READ_PERMISSION, "invalid or expired"),
            (500, "HTTP 500", crs.RULESET_READ_PERMISSION),
        ):
            with self.subTest(status=status), self.assertRaises(crs.Refused) as cm:
                crs.read_ruleset(FakeApi(tr.HttpStatus(url, status)), proof)
            msg = str(cm.exception)
            self.assertIn("cannot read ruleset 22326541", msg)
            self.assertIn(want, msg)
            self.assertNotIn(unwanted, msg)
            self.assertNotIn(crs.ENV_READ_PERMISSION, msg)

    def test_branch_policies_are_a_closed_shape(self) -> None:
        crs = self._crs()
        main = {"id": 1, "node_id": "GBP_1", "name": "main", "type": "branch"}

        def parse(policies: object) -> object:
            return crs.parse_env_policy(_ENV_MAIN_ONLY, lambda: policies)

        for item in (main, {"name": "main", "type": "branch"}, {"id": 7, "name": "main", "type": "branch"}):
            with self.subTest(admitted=item):
                self.assertIsInstance(parse({"total_count": 1, "branch_policies": [item]}), crs.CustomMainOnly)
        refused = (
            {"total_count": 1, "branch_policies": [main], "extra": 1},
            {"total_count": 1},
            {"branch_policies": [main]},
            {"total_count": 1.0, "branch_policies": [main]},
            {"total_count": 1, "branch_policies": (main,)},
            {"total_count": 1, "branch_policies": [main, main]},
            {"total_count": 1, "branch_policies": ["main"]},
            {"total_count": 1, "branch_policies": [{**main, "pattern": "*"}]},
            {"total_count": 1, "branch_policies": [{"name": "main"}]},
            {"total_count": 1, "branch_policies": [{"type": "branch"}]},
            {"total_count": 1, "branch_policies": [{**main, "id": "1"}]},
            {"total_count": 1, "branch_policies": [{**main, "id": True}]},
            {"total_count": 1, "branch_policies": [{**main, "node_id": 1}]},
            {"total_count": 1, "branch_policies": [{**main, "name": "Main"}]},
            {"total_count": 1, "branch_policies": [{**main, "type": "tag"}]},
        )
        for policies in refused:
            with self.subTest(refused=policies), self.assertRaises(crs.Refused) as cm:
                parse(policies)
            self.assertIn("RECONCILIATION.md", str(cm.exception))

    def test_the_admin_read_token_permissions_have_one_home(self) -> None:
        crs = self._crs()
        with open(os.path.join(HERE, "RECONCILIATION.md"), encoding="utf-8") as f:
            doc = " ".join(f.read().split())
        listed = " and ".join(f"`{p}`" for p in crs.ADMIN_READ_TOKEN_PERMISSIONS)
        self.assertIn(f"exactly the repository permissions {listed}", doc)
        with open(os.path.join(HERE, "..", "workflows", "ruleset-admin-read.yml"), encoding="utf-8") as f:
            header = f.read()
        self.assertIn(".github/ci/RECONCILIATION.md", header)
        for permission in crs.ADMIN_READ_TOKEN_PERMISSIONS:
            name = permission.split(":")[0]
            with self.subTest(permission=permission):
                self.assertNotIn(f"{name}:", header)

    def test_repo_required_set_is_the_derived_set(self) -> None:
        import subprocess

        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "check_required_set.py")], capture_output=True, text=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


class TestGithubEnvHelper(unittest.TestCase):
    """The helper re-checks its own contract at run time (defence in depth)."""

    HELPER = os.path.join(HERE, "github-env.sh")

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.env_file = os.path.join(self._tmpdir.name, "env")
        open(self.env_file, "w").close()

    def run_helper(self, *args: str) -> int:
        import subprocess

        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_ENV": self.env_file}
        return subprocess.run(["bash", self.HELPER, *args], env=env, capture_output=True, check=False).returncode

    def written(self) -> str:
        with open(self.env_file) as f:
            return f.read()

    def test_allowlisted_key_is_written(self) -> None:
        self.assertEqual(self.run_helper("CI_JOB_BIN_NAME", "ipe"), 0)
        self.assertEqual(self.written(), "CI_JOB_BIN_NAME=ipe\n")

    def test_refusals_write_nothing(self) -> None:
        for args in (
            ("OTHER_KEY", "x"),
            ("CI_JOB_OTHER", "x"),
            ("CI_JOB_", "x"),
            ("RUSTC_WRAPPER", "sccache"),
            ("ci_job_bin_name", "x"),
            ("BIN_NAME", "x"),
            ("# Keys", "x"),
            ("CI_JOB_BIN_NAME", "ipe\nRUSTC_WRAPPER=evil"),
            ("CI_JOB_BIN_NAME", "ipe\r"),
            ("CI_JOB_BIN_NAME",),
            ("CI_JOB_BIN_NAME", "a", "b"),
        ):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_helper(*args), 0)
                self.assertEqual(self.written(), "")


class TestPhaseVerdictAction(unittest.TestCase):
    """The composite every check-11 verdict runs: fails closed on any event
    of its phase unless every aggregated job succeeded."""

    SCRIPT = _phase_verdict_script()

    def run_verdict(self, event: str, results: str, *, phase: str = "tests", tier: str | None = None,
                    scope: str = "true") -> subprocess.CompletedProcess[str]:
        if tier is None:
            tier = "false" if event in shared_mod.PHASE_EXCLUDES[phase] else "true"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_EVENT_NAME": event,
            "RESULTS": results,
            "PHASE": phase,
            "TIER": tier,
            "SCOPE": scope,
            "SCOPES": "",
        }
        return subprocess.run(["bash", "-c", self.SCRIPT], env=env, capture_output=True, text=True, timeout=30)

    def assertPasses(self, *a: object, **kw: object) -> None:
        r = self.run_verdict(*a, **kw)  # type: ignore[arg-type]
        self.assertEqual(r.returncode, 0, r.stderr)

    def assertFails(self, needle: str, *a: object, **kw: object) -> None:
        r = self.run_verdict(*a, **kw)  # type: ignore[arg-type]
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn(needle, r.stderr)

    def test_queue_run_with_every_job_green_passes(self) -> None:
        self.assertPasses("merge_group", "changes=success a=success b=success")

    def test_queue_run_with_a_red_job_fails(self) -> None:
        for bad in ("failure", "cancelled"):
            self.assertFails(f"b={bad}", "merge_group", f"changes=success a=success b={bad}")

    def test_queue_run_with_a_skipped_job_fails(self) -> None:
        self.assertFails("must run every aggregated job its scope selects: b=skipped", "merge_group",
                         "changes=success a=success b=skipped")

    def test_post_merge_push_with_a_skipped_job_fails(self) -> None:
        self.assertFails("must run every aggregated job", "push", "changes=success a=skipped", phase="post_merge")

    def test_pull_request_skip_is_vacuous(self) -> None:
        self.assertPasses("pull_request", "changes=success a=skipped b=skipped")

    def test_pull_request_red_still_fails(self) -> None:
        self.assertFails("a=failure", "pull_request", "changes=success a=failure")

    def test_out_of_scope_skip_is_vacuous_but_red_fails(self) -> None:
        self.assertPasses("merge_group", "changes=success a=skipped", scope="false")
        self.assertFails("a=cancelled", "merge_group", "changes=success a=cancelled", scope="false")

    def test_tier_disagreeing_with_the_event_fails(self) -> None:
        self.assertFails("disagrees with event", "merge_group", "changes=success a=skipped", tier="false")
        self.assertFails("disagrees with event", "pull_request", "changes=success a=success", tier="true")

    def test_red_or_skipped_classifier_fails(self) -> None:
        for bad in ("failure", "cancelled", "skipped"):
            self.assertFails("first pair must be changes=success", "pull_request", f"changes={bad} a=skipped")

    def test_changes_not_first_fails(self) -> None:
        self.assertFails("first pair must be changes=success", "merge_group", "a=success changes=success")

    def test_malformed_or_empty_results_fail(self) -> None:
        self.assertFails("malformed result pair", "merge_group", "changes=success a")
        self.assertFails("no aggregated job besides changes", "merge_group", "changes=success")
        self.assertFails("no aggregated job besides changes", "merge_group", "")

    def test_bad_flags_fail(self) -> None:
        self.assertFails("unknown phase", "merge_group", "changes=success a=success", phase="cheap", tier="true")
        self.assertFails("phase flag is neither", "merge_group", "changes=success a=success", tier="")
        self.assertFails("scope flag is neither", "merge_group", "changes=success a=success", scope="")

    def test_event_membership_matches_the_phase_ssot(self) -> None:
        """The composite derives phase membership from the event on its own;
        it agrees with `PHASE_EXCLUDES` (the `changes` outputs' source) on
        every trigger, so neither can drift from the other."""
        events = ("pull_request", "merge_group", "push", "schedule", "workflow_dispatch")
        for phase in phase_routing.VERDICT_PHASES:
            for event in events:
                member = event not in shared_mod.PHASE_EXCLUDES[phase]
                with self.subTest(phase=phase, event=event):
                    self.assertPasses(event, "changes=success a=success", phase=phase,
                                      tier="true" if member else "false")
                    self.assertFails("disagrees with event", event, "changes=success a=success", phase=phase,
                                     tier="false" if member else "true")


class TestAptInstallScript(unittest.TestCase):
    """The apt action's own `run` text, executed with `sudo` stubbed (an apt
    or dpkg command exits `rc`; the mirror edit runs for real on source files
    under a scratch `/etc/apt`; the signed listing prints `uris`): it refuses
    every input it cannot pass to apt as written, repoints each failed attempt
    to the next mirror and names each file it repointed, warns with the hosts
    it found when an attempt has nothing to repoint, keeps a cached archive
    only when its name, size and SHA-256 or SHA-512 match the signed listing,
    kills a command that ignores its cap's stop, and fails when every attempt
    fails. Every apt command reads only the Ubuntu source files, linked into a
    fresh directory (`SOURCES` in the recorded lines), never the image's other
    sources."""

    _OPTS = (
        "-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30"
        " -o Dir::Etc::sourcelist=SOURCES/sources.list -o Dir::Etc::sourceparts=SOURCES/parts"
        " -o APT::Get::List-Cleanup=false"
    )
    _CAP = "timeout -k 30 360"
    # A runner's mirror list and deb822 sources, as the Ubuntu runner images
    # ship them (the mirror host varies with the provider).
    _SOURCES = {
        "apt-mirrors.txt": "http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\nhttps://archive.ubuntu.com/ubuntu/\tpriority:2\n",
        "sources.list.d/ubuntu.sources": "Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\n",
    }
    # The runner image's Ubuntu deb822 source, which reads its mirrors from
    # `apt-mirrors.txt`; a run with no `sources` named plants it alone.
    _RUNNER_SOURCES = {
        "sources.list.d/ubuntu.sources": (
            "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\nSuites: noble noble-updates\n"
            "Components: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        ),
    }
    # A runner image's third-party sources beside the Ubuntu ones, one of them
    # the source whose update answers 403 / "is no longer signed".
    _THIRD_PARTY = {
        "sources.list.d/microsoft-prod.list": "deb [arch=amd64] https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n",
        "sources.list.d/azure-cli.sources": "Types: deb\nURIs: https://packages.microsoft.com/repos/azure-cli/\nSuites: resolute\n",
    }
    # The runner's `/etc/apt/apt-mirrors.txt` on the Azure-hosted image: the
    # 144-byte `Mirrorlist` its apt update fetches, as the runner image's apt
    # source setup writes it.
    _AZURE_MIRRORS = (
        "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
        "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
        "https://security.ubuntu.com/ubuntu/\tpriority:3\n"
    )

    def run_script(
        self,
        packages: str,
        archives: str = "",
        recommends: str = "false",
        rc: int = 0,
        lc_all: str = "en_US.UTF-8",
        sources: dict[str, str] | None = None,
        hang: bool = False,
        script: str | None = None,
        uris: str = "",
        uris_rc: int = 0,
        debs: dict[str, bytes | None] | None = None,
        runner_temp: str = "{tmp}",
    ) -> tuple[int, list[str]]:
        """Exit status and recorded `sudo` argv lines; `{tmp}` in `archives`
        and `runner_temp` is a writable scratch directory. `/etc/apt/` in the
        script reads a scratch directory holding `sources`, so the host's own
        apt sources are never read or edited. `hang` runs each capped command,
        its durations cut to one second, as a process that ignores the stop
        signal. The signed listing (`--print-uris`) prints `uris` and exits
        `uris_rc`. `debs` are planted in `archives` before the run (`None`
        plants a directory); `self.left` names what is left there after.
        `sources` defaults to `_RUNNER_SOURCES`; `self.source_links` maps each
        entry of the linked source directory to its link target."""
        if sources is None:
            sources = self._RUNNER_SOURCES
        if script is None:
            doc = shared_mod._read_action(os.path.join(_RT_REPO, ".github", "actions", "apt-install", "action.yml"))
            script = doc["runs"]["steps"][0]["run"]
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc", "apt")
            os.makedirs(os.path.join(etc, "sources.list.d"))
            archives = archives.replace("{tmp}", tmp)
            for name, content in (debs or {}).items():
                os.makedirs(archives, exist_ok=True)
                if content is None:
                    os.makedirs(os.path.join(archives, name))
                else:
                    with open(os.path.join(archives, name), "wb") as f:
                        f.write(content)
            uris_file = os.path.join(tmp, "uris.txt")
            with open(uris_file, "w", encoding="utf-8") as f:
                f.write(uris)
            for name, text in (sources or {}).items():
                with open(os.path.join(etc, name), "w", encoding="utf-8") as f:
                    f.write(text)
            self.etc = etc
            script = script.replace("/etc/apt/", etc + "/")
            log = os.path.join(tmp, "sudo.log")
            stub = os.path.join(tmp, "sudo")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/bash\n"
                    'printf \'%s\\n\' "$*" >> "$SUDO_LOG"\n'
                    'if [ "$1" = sed ]; then exec "$@"; fi\n'
                    '[ "$1" = timeout ] || exit 0\n'
                    'if [[ " $* " == *" --print-uris "* ]]; then cat "$SUDO_URIS"; exit "$SUDO_URIS_RC"; fi\n'
                    'if [ -n "$SUDO_HANG" ]; then\n'
                    "  shift\n"
                    "  pre=()\n"
                    '  while [[ "$1" == -* ]]; do pre+=("$1" 1); shift 2; done\n'
                    "  exec timeout \"${pre[@]}\" 1 bash -c 'trap \"\" TERM; sleep 20'\n"
                    "fi\n"
                    'exit "$SUDO_RC"\n'
                )
            os.chmod(stub, 0o755)
            env = {
                "PATH": tmp + os.pathsep + os.environ.get("PATH", ""),
                "SUDO_LOG": log,
                "SUDO_RC": str(rc),
                "SUDO_HANG": "1" if hang else "",
                "SUDO_URIS": uris_file,
                "SUDO_URIS_RC": str(uris_rc),
                "LC_ALL": lc_all,
                "APT_PACKAGES": packages,
                "APT_ARCHIVES": archives,
                "APT_NO_RECOMMENDS": recommends,
                "RUNNER_TEMP": runner_temp.replace("{tmp}", tmp),
            }
            done = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60, check=False)
            self.stdout, self.stderr = done.stdout, done.stderr
            self.left = sorted(os.listdir(archives)) if archives and os.path.isdir(archives) else []
            self.source_links = {}
            temp = env["RUNNER_TEMP"]
            for made in sorted(os.listdir(temp)) if os.path.isabs(temp) and os.path.isdir(temp) else []:
                if made.startswith("apt-sources."):
                    for walked, dirs, files in os.walk(os.path.join(temp, made)):
                        for entry in dirs + files:
                            path = os.path.join(walked, entry)
                            rel = os.path.relpath(path, os.path.join(temp, made))
                            self.source_links[rel] = os.readlink(path) if os.path.islink(path) else "directory"
            self.edited = {}
            for name in (sources or {}):
                with open(os.path.join(etc, name), encoding="utf-8") as f:
                    self.edited[name] = f.read()
            calls = open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else []
        calls = [re.sub(r"/[^\s=]*/apt-sources\.[A-Za-z0-9]{6}", "SOURCES", c) for c in calls]
        return done.returncode, calls

    def test_apt_reads_only_the_ubuntu_source_files(self) -> None:
        # The image's third-party sources sit beside the Ubuntu ones; the
        # linked directory names only the Ubuntu files, and every apt command
        # reads that directory, never `/etc/apt/sources.list.d`.
        ubuntu = {"sources.list": "deb http://archive.ubuntu.com/ubuntu/ resolute main\n", **self._RUNNER_SOURCES}
        for sources, links in (
            ({**ubuntu, **self._THIRD_PARTY}, {"sources.list": "sources.list", "parts/ubuntu.sources": "sources.list.d/ubuntu.sources"}),
            ({**self._RUNNER_SOURCES, **self._THIRD_PARTY}, {"parts/ubuntu.sources": "sources.list.d/ubuntu.sources"}),
            ({"sources.list": ubuntu["sources.list"], **self._THIRD_PARTY}, {"sources.list": "sources.list"}),
        ):
            with self.subTest(sources=sorted(sources)):
                with tempfile.TemporaryDirectory() as archives:
                    code, calls = self.run_script("bubblewrap", archives=archives, sources=sources)
                self.assertEqual(code, 0, self.stderr)
                self.assertEqual(
                    self.source_links,
                    {"parts": "directory", **{k: os.path.join(self.etc, v) for k, v in links.items()}},
                )
                apt = [c for c in calls if " apt-get " in c]
                self.assertEqual(len(apt), 3, calls)
                for call in apt:
                    self.assertIn(f" apt-get {self._OPTS} ", call)
                    self.assertNotIn("/etc/apt", call)
                    self.assertNotIn(self.etc, call)

    def test_no_ubuntu_source_file_refused(self) -> None:
        # With neither Ubuntu source file there is nothing to install from;
        # the image's third-party sources are never read in their place.
        for sources in (self._THIRD_PARTY, {"apt-mirrors.txt": self._AZURE_MIRRORS, **self._THIRD_PARTY}, {}):
            with self.subTest(sources=sorted(sources)):
                code, calls = self.run_script("bubblewrap", sources=sources)
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, [])
                self.assertIn("so there is no Ubuntu source to install from", self.stderr)
                self.assertEqual(self.source_links, {})

    def test_control_installs(self) -> None:
        with tempfile.TemporaryDirectory() as archives:
            code, calls = self.run_script("bubblewrap python3", archives=archives, recommends="true")
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(len(calls), 4, calls)
        self.assertEqual(calls[:2], [f"{self._CAP} dpkg --configure -a", f"{self._CAP} apt-get {self._OPTS} update"])
        # The listing asks for SHA-256 and lists into a fresh empty archive
        # directory, so it names every archive the install needs, never only
        # the ones the cache lacks.
        self.assertRegex(
            calls[2],
            "^"
            + re.escape(f"{self._CAP} apt-get {self._OPTS} -y --no-install-recommends -o Acquire::ForceHash=SHA256 -o Dir::Cache::archives=")
            + r"/\S+/apt-listing\.[A-Za-z0-9]{6} "
            + re.escape("--print-uris install bubblewrap python3")
            + "$",
        )
        self.assertNotIn(archives, calls[2])
        self.assertEqual(
            calls[3],
            f"{self._CAP} apt-get {self._OPTS} -y --no-install-recommends -o Dir::Cache::archives={archives} install bubblewrap python3",
        )

    def test_unpassable_input_refused(self) -> None:
        for packages, archives, recommends in (
            ("", "", "false"),
            ("   ", "", "false"),
            ("bubblewrap\n-o evil", "", "false"),
            ("bubblewrap -o", "", "false"),
            ("-y", "", "false"),
            ("Bubblewrap", "", "false"),
            ("caf\u00e9", "", "false"),
            ("a;b", "", "false"),
            ("x", "", "yes"),
            ("x", "relative/dir", "false"),
            ("x", "{tmp}/../escaped", "false"),
            ("x", "{tmp}/./x", "false"),
            ("x", "/tmp/a b", "false"),
            ("x", "/tmp/x\n/etc", "false"),
            ("x", "/tmp/x/", "false"),
        ):
            with self.subTest(packages=packages, archives=archives, recommends=recommends):
                code, calls = self.run_script(packages, archives, recommends)
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, [])

    def test_unlistable_runner_temp_refused(self) -> None:
        # A cached archive directory needs a place to list the signed index
        # into; without one the install is refused before any apt command.
        for runner_temp in ("", "relative", "{tmp}/absent", "{tmp}/a b"):
            with self.subTest(runner_temp=runner_temp):
                code, calls = self.run_script("x", archives="{tmp}/archives", runner_temp=runner_temp)
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, [])
                self.assertIn("RUNNER_TEMP must be an existing absolute directory", self.stderr)

    def test_every_attempt_failing_fails(self) -> None:
        code, calls = self.run_script("bubblewrap", rc=1)
        self.assertNotEqual(code, 0)
        self.assertEqual([c for c in calls if "dpkg --configure -a" in c], [f"{self._CAP} dpkg --configure -a"] * 3)

    def test_each_failed_attempt_repoints_to_the_next_mirror(self) -> None:
        code, _calls = self.run_script("bubblewrap", rc=1, sources=self._SOURCES)
        self.assertNotEqual(code, 0)
        mirrors = f"{self.etc}/apt-mirrors.txt"
        deb822 = f"{self.etc}/sources.list.d/ubuntu.sources"
        self.assertEqual(
            [line for line in self.stdout.splitlines() if "repoints" in line],
            [
                f"apt attempt 2 repoints {mirrors} to archive.ubuntu.com",
                f"apt attempt 2 repoints {deb822} to archive.ubuntu.com",
                f"apt attempt 3 repoints {mirrors} to mirrors.edge.kernel.org",
                f"apt attempt 3 repoints {deb822} to mirrors.edge.kernel.org",
            ],
        )
        self.assertEqual(
            self.edited,
            {
                "apt-mirrors.txt": "http://mirrors.edge.kernel.org/ubuntu/\tpriority:1\nhttps://mirrors.edge.kernel.org/ubuntu/\tpriority:2\n",
                "sources.list.d/ubuntu.sources": "Types: deb\nURIs: http://mirrors.edge.kernel.org/ubuntu/\nSuites: noble-security\n",
            },
        )
        self.assertNotIn("::warning::", self.stdout)
        self.assertIn("every mirror failed", self.stderr)

    def test_attempt_with_nothing_to_repoint_warns(self) -> None:
        # An arm64 runner's sources name ports.ubuntu.com, which no fallback
        # mirror serves, and an unknown provider's host matches no Ubuntu
        # archive role: the attempt says so, naming the hosts it found,
        # instead of claiming a repoint.
        ports = {"sources.list.d/ubuntu.sources": "URIs: http://ports.ubuntu.com/ubuntu-ports/\n"}
        unknown = {"apt-mirrors.txt": "http://mirror.example.net/ubuntu/\tpriority:1\n", **ports}
        for sources, hosts in ((self._RUNNER_SOURCES, "none"), (ports, "ports.ubuntu.com"), (unknown, "mirror.example.net ports.ubuntu.com")):
            with self.subTest(sources=sources):
                code, _calls = self.run_script("bubblewrap", rc=1, sources=sources)
                self.assertNotEqual(code, 0)
                self.assertNotIn("repoints", self.stdout)
                self.assertEqual(
                    [line for line in self.stdout.splitlines() if line.startswith("::warning::")],
                    [
                        f"::warning::apt-install: attempt {n} found no Ubuntu archive or security source to repoint (source hosts: {hosts}), so it retries the same mirrors"
                        for n in (2, 3)
                    ],
                )
                self.assertEqual(self.edited, sources)

    def test_runner_mirror_lists_are_repointed(self) -> None:
        # The mirror host varies with the provider; each runner list is
        # repointed whole, and no warning claims the fallback did nothing.
        ec2 = self._SOURCES["apt-mirrors.txt"]
        for mirrors in (self._AZURE_MIRRORS, ec2):
            with self.subTest(mirrors=mirrors):
                code, _calls = self.run_script("bubblewrap", rc=1, sources={**self._RUNNER_SOURCES, "apt-mirrors.txt": mirrors})
                self.assertNotEqual(code, 0)
                self.assertEqual(
                    [line for line in self.stdout.splitlines() if "repoints" in line],
                    [f"apt attempt {n} repoints {self.etc}/apt-mirrors.txt to {m}" for n, m in ((2, "archive.ubuntu.com"), (3, "mirrors.edge.kernel.org"))],
                )
                self.assertNotIn("::warning::", self.stdout)
                self.assertNotIn(".archive.ubuntu.com", self.edited["apt-mirrors.txt"])
                self.assertNotIn("security.ubuntu.com", self.edited["apt-mirrors.txt"])

    # A cached archive set: name -> content. The signed listing below names
    # each with the size and hash the archive the index vouches for has.
    _GOOD = b"good archive bytes"
    _ARCHIVES = {
        "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb": _GOOD,
        "vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb": b"epoch archive",
        "rake_13.0.6-2_all.deb": b"sha512 archive",
        "at_3.2.5-1ubuntu1_amd64.deb": b"tampered bytes!!!!",
        "ruby3.0_3.0.2-7ubuntu2.13_amd64.deb": b"md5 listed",
        "stale_1.0-1_amd64.deb": b"no longer listed",
        "libruby3.0_3.0.2-7ubuntu2.13_amd64.deb": b"listed twice",
    }

    def _listing(self) -> str:
        """`apt-get --print-uris` output with `-o Acquire::ForceHash=SHA256`
        in the shape apt prints it (its progress lines, then one
        `'<uri>' <file> <size> <TYPE>:<hex>` line per archive), with sizes
        and hashes computed over `_ARCHIVES`."""
        good = self._GOOD
        tampered_source = b"original bytes!!!!"
        self.assertEqual(len(tampered_source), len(self._ARCHIVES["at_3.2.5-1ubuntu1_amd64.deb"]))
        epoch = self._ARCHIVES["vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb"]
        sha512 = self._ARCHIVES["rake_13.0.6-2_all.deb"]
        md5 = self._ARCHIVES["ruby3.0_3.0.2-7ubuntu2.13_amd64.deb"]
        twice = self._ARCHIVES["libruby3.0_3.0.2-7ubuntu2.13_amd64.deb"]
        pool = "http://azure.archive.ubuntu.com/ubuntu/pool/main"
        return (
            "Reading package lists...\n"
            "Building dependency tree...\n"
            "Reading state information...\n"
            "0 upgraded, 7 newly installed, 0 to remove and 32 not upgraded.\n"
            "Need to get 63.2 MB of archives.\n"
            f"'{pool}/a/atk1.0/gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb' gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb {len(good)} SHA256:{hashlib.sha256(good).hexdigest()}\n"
            f"'{pool}/v/vim/vim-gui-common_8.2.3995-1ubuntu2.36_all.deb' vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb {len(epoch)} SHA256:{hashlib.sha256(epoch).hexdigest()}\n"
            f"'{pool}/r/rake/rake_13.0.6-2_all.deb' rake_13.0.6-2_all.deb {len(sha512)} SHA512:{hashlib.sha512(sha512).hexdigest()}\n"
            f"'{pool}/a/at/at_3.2.5-1ubuntu1_amd64.deb' at_3.2.5-1ubuntu1_amd64.deb {len(tampered_source)} SHA256:{hashlib.sha256(tampered_source).hexdigest()}\n"
            f"'{pool}/r/ruby3.0/ruby3.0_3.0.2-7ubuntu2.13_amd64.deb' ruby3.0_3.0.2-7ubuntu2.13_amd64.deb {len(md5)} MD5Sum:{hashlib.md5(md5).hexdigest()}\n"
            f"'{pool}/r/ruby3.0/libruby3.0_3.0.2-7ubuntu2.13_amd64.deb' libruby3.0_3.0.2-7ubuntu2.13_amd64.deb {len(twice)} SHA256:{hashlib.sha256(twice).hexdigest()}\n"
            f"'{pool}/r/ruby3.0/libruby3.0_3.0.2-7ubuntu2.13_amd64.deb' libruby3.0_3.0.2-7ubuntu2.13_amd64.deb {len(twice)} SHA256:{hashlib.sha256(b'other').hexdigest()}\n"
            f"'{pool}/u/unparsed/unparsed_1_amd64.deb' unparsed_1_amd64.deb\n"
        )

    def test_cached_archives_kept_only_when_the_signed_listing_vouches(self) -> None:
        code, calls = self.run_script("libwebkit2gtk-4.1-dev", archives="{tmp}/archives", uris=self._listing(), debs=self._ARCHIVES)
        self.assertEqual(code, 0, self.stderr)
        # Kept: a variant-named archive, an epoch (`%3a`) name and a SHA-512
        # entry, each matching. Removed: a same-size tampered archive, an
        # MD5-only entry (a hash type it does not trust), an unlisted one and
        # one listed twice with two hashes.
        self.assertEqual(
            self.left,
            ["gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb", "partial", "rake_13.0.6-2_all.deb", "vim-gui-common_2%3a8.2.3995-1ubuntu2.36_all.deb"],
        )
        warnings = [line for line in self.stdout.splitlines() if line.startswith("::warning::")]
        self.assertEqual(
            warnings,
            [
                "::warning::apt-install: 1 archive lines of the signed listing did not parse, so no cached copy of them is kept",
                *(
                    f"::warning::apt-install: cached {n} does not match the signed index, so it is removed and fetched again"
                    for n in ("at_3.2.5-1ubuntu1_amd64.deb", "libruby3.0_3.0.2-7ubuntu2.13_amd64.deb", "ruby3.0_3.0.2-7ubuntu2.13_amd64.deb")
                ),
            ],
        )
        self.assertIn("apt attempt 1 keeps 3 cached archives the signed index lists and removes 4", self.stdout)
        self.assertTrue(calls[-1].endswith("install libwebkit2gtk-4.1-dev"), calls)

    def test_skipped_hash_comparison_keeps_the_tampered_archive(self) -> None:
        # Mutation check: with the hash comparison removed, the same-size
        # tampered archive survives, so the test above discriminates.
        doc = shared_mod._read_action(os.path.join(_RT_REPO, ".github", "actions", "apt-install", "action.yml"))
        script = doc["runs"]["steps"][0]["run"]
        compare = '"${actual%% *}" == "$digest"'
        self.assertEqual(script.count(compare), 1)
        code, _calls = self.run_script(
            "x", archives="{tmp}/archives", uris=self._listing(), debs=self._ARCHIVES, script=script.replace(compare, "-n $digest")
        )
        self.assertEqual(code, 0, self.stderr)
        self.assertIn("at_3.2.5-1ubuntu1_amd64.deb", self.left)

    def test_symlinked_cached_archive_removed(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            target = os.path.join(outside, "real.deb")
            with open(target, "wb") as f:
                f.write(self._GOOD)
            name = "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb"
            listing = self._listing()
            with tempfile.TemporaryDirectory() as tmp:
                archives = os.path.join(tmp, "archives")
                os.makedirs(archives)
                os.symlink(target, os.path.join(archives, name))
                code, _calls = self.run_script("x", archives=archives, uris=listing)
            self.assertEqual(code, 0, self.stderr)
            self.assertEqual(self.left, ["partial"])
            self.assertTrue(os.path.isfile(target))

    def test_unlisted_entry_of_any_extension_removed(self) -> None:
        # apt names a cached archive after the index's file extension, so a
        # cached entry not spelled `*.deb` is checked like any other: only
        # apt's own `partial` directory and `lock` file stay unlisted.
        debs: dict[str, bytes | None] = {
            "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb": self._GOOD,
            "at_3.2.5-1ubuntu1_amd64.udeb": b"original bytes!!!!",
            "notes.txt": b"x",
            "lock": b"",
        }
        code, _calls = self.run_script("x", archives="{tmp}/archives", uris=self._listing(), debs=debs)
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(self.left, ["gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb", "lock", "partial"])
        self.assertIn("keeps 1 cached archives the signed index lists and removes 2", self.stdout)

    def test_symlinked_partial_and_lock_removed(self) -> None:
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "archives")
            os.makedirs(archives)
            os.symlink(outside, os.path.join(archives, "partial"))
            os.symlink(os.path.join(outside, "lock"), os.path.join(archives, "lock"))
            code, _calls = self.run_script("x", archives=archives, uris=self._listing())
            self.assertEqual(code, 0, self.stderr)
            # apt needs a real `partial` directory beside the archives, so the
            # filter makes one again after removing the planted link.
            self.assertEqual(self.left, ["partial"])
            self.assertEqual(os.listdir(outside), [])
            self.assertTrue(os.path.isdir(os.path.join(archives, "partial")) and not os.path.islink(os.path.join(archives, "partial")))

    def test_partial_not_a_directory_replaced(self) -> None:
        # A cached `partial` that is a file or a socket is removed like any
        # unlisted entry and apt gets a real directory in its place, never a
        # step that dies on the stale entry.
        for kind in ("file", "socket"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                archives = os.path.join(tmp, "archives")
                os.makedirs(archives)
                partial = os.path.join(archives, "partial")
                if kind == "file":
                    with open(partial, "wb") as f:
                        f.write(b"x")
                else:
                    sock = socket.socket(socket.AF_UNIX)
                    sock.bind(partial)
                    sock.close()
                code, calls = self.run_script("x", archives=archives, uris=self._listing())
                self.assertEqual(code, 0, self.stderr)
                self.assertEqual(self.left, ["partial"])
                self.assertTrue(os.path.isdir(partial) and not os.path.islink(partial))
                self.assertTrue(calls[-1].endswith(" install x"), calls)

    def test_directory_named_as_archive_refused(self) -> None:
        code, calls = self.run_script("x", archives="{tmp}/archives", uris=self._listing(), debs={"odd_1_amd64.deb": None})
        self.assertNotEqual(code, 0)
        self.assertIn("a cached archive is a directory", self.stderr)
        self.assertFalse(any(c.endswith("install x") and "--print-uris" not in c for c in calls), calls)

    def test_failed_listing_never_reaches_the_install(self) -> None:
        code, calls = self.run_script("x", archives="{tmp}/archives", uris=self._listing(), uris_rc=1, debs=self._ARCHIVES)
        self.assertNotEqual(code, 0)
        self.assertEqual(len([c for c in calls if "--print-uris" in c]), 3)
        self.assertFalse(any(c.endswith("install x") and "--print-uris" not in c for c in calls), calls)
        self.assertIn("failed at verify", self.stdout)

    def test_empty_listing_removes_every_cached_archive(self) -> None:
        # Nothing to fetch (every package already installed) or a listing
        # with no archive line: no cached archive is vouched for.
        code, _calls = self.run_script("x", archives="{tmp}/archives", uris="Reading package lists...\n", debs=self._ARCHIVES)
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(self.left, ["partial"])

    def test_command_ignoring_its_stop_is_killed(self) -> None:
        # Each capped command ignores SIGTERM for 20 s; the kill grace ends it
        # within a second of its (shortened) cap, so all three attempts finish
        # well inside the subprocess timeout.
        start = time.monotonic()
        code, calls = self.run_script("bubblewrap", hang=True)
        self.assertNotEqual(code, 0)
        self.assertLess(time.monotonic() - start, 15)
        self.assertEqual([c for c in calls if "dpkg --configure -a" in c], [f"{self._CAP} dpkg --configure -a"] * 3)

    def test_first_success_stops(self) -> None:
        code, calls = self.run_script("bubblewrap")
        self.assertEqual(code, 0)
        self.assertNotIn("repoints", self.stdout)
        self.assertEqual(len(calls), 3)

    def test_mirror_edit_rewrites_every_ubuntu_archive_host(self) -> None:
        doc = shared_mod._read_action(os.path.join(_RT_REPO, ".github", "actions", "apt-install", "action.yml"))
        script = doc["runs"]["steps"][0]["run"]
        edit = next(line.strip() for line in script.splitlines() if "sed -i -E" in line)
        expr = edit.split('"')[1]
        host = next(line.strip() for line in script.splitlines() if line.strip().startswith("source_host="))
        source_host = host.split("'")[1]
        sources = (
            "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
            "URIs: http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\n"
            "URIs: http://security.ubuntu.com/ubuntu/\n"
            "URIs: https://archive.ubuntu.com/ubuntu/\n"
            "URIs: http://ports.ubuntu.com/ubuntu-ports/\n"
        )
        for mirror in ("archive.ubuntu.com", "mirrors.edge.kernel.org"):
            with self.subTest(mirror=mirror):
                done = subprocess.run(
                    ["bash", "-c", f'printf "{sources}" | sed -E "{expr}"'],
                    env={"PATH": os.environ.get("PATH", ""), "mirror": mirror, "source_host": source_host},
                    capture_output=True, text=True, timeout=30, check=True,
                )
                self.assertEqual(
                    done.stdout.splitlines(),
                    [
                        f"http://{mirror}/ubuntu/\tpriority:1",
                        f"URIs: http://{mirror}/ubuntu/",
                        f"URIs: http://{mirror}/ubuntu/",
                        f"URIs: https://{mirror}/ubuntu/",
                        "URIs: http://ports.ubuntu.com/ubuntu-ports/",
                    ],
                )


class TestWebviewLinkDepsScript(unittest.TestCase):
    """The webview link deps action's own `run` texts, executed: the image
    identity keeps only key-safe values, and the archive check prunes every
    archive no installed package names and fails the job on an archive the
    save could not read."""

    # `dpkg-query -W -f='${db:Status-Abbrev}\t${Package}_${Version}\n'` rows
    # as dpkg prints them: a three-character status, a tab, then the
    # package and version (an epoch spelled with `:`).
    _INSTALLED = (
        "ii \tgir1.2-atk-1.0_2.60.4-0ubuntu0.1\n"
        "ii \tacpid_1:2.0.33-1ubuntu1\n"
        "rc \told-pkg_1.0-1\n"
    )

    def step_run(self, step_id: str) -> str:
        doc = shared_mod._read_action(os.path.join(_RT_REPO, ".github", "actions", "webview-link-deps", "action.yml"))
        step = next(st for st in doc["runs"]["steps"] if st.get("id") == step_id)
        return step["run"]

    def run_step(self, step_id: str, env: dict[str, str], tmp: str, installed: str | None = None) -> tuple[int, dict[str, str]]:
        """Exit status and the `GITHUB_OUTPUT` pairs; `installed` stubs
        `dpkg-query` on `PATH`."""
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        if installed is not None:
            rows = os.path.join(tmp, "rows")
            with open(rows, "w", encoding="utf-8") as f:
                f.write(installed)
            stub = os.path.join(bin_dir, "dpkg-query")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(f"#!/bin/bash\ncat {rows}\n")
            os.chmod(stub, 0o755)
        out = os.path.join(tmp, "output")
        open(out, "w").close()
        full = {"PATH": bin_dir + os.pathsep + os.environ.get("PATH", ""), "GITHUB_OUTPUT": out, **env}
        done = subprocess.run(["bash", "-c", self.step_run(step_id)], env=full, capture_output=True, text=True, timeout=60, check=False)
        self.stdout, self.stderr = done.stdout, done.stderr
        with open(out, encoding="utf-8") as f:
            pairs = dict(line.split("=", 1) for line in f.read().splitlines())
        return done.returncode, pairs

    def test_image_identity_keeps_only_key_safe_values(self) -> None:
        for image_os, image, want_os, want_image in (
            ("ubuntu26", "20261111.196.1", "ubuntu26", "20261111.196.1"),
            ("ubuntu 26", "2026$(id)", "unknown", "unknown"),
            ("", "", "unknown", "unknown"),
            ("ubuntu26-x", "a/b", "unknown", "unknown"),
        ):
            with self.subTest(image_os=image_os, image=image), tempfile.TemporaryDirectory() as tmp:
                code, out = self.run_step("apt-image", {"ImageOS": image_os, "ImageVersion": image}, tmp)
                self.assertEqual(code, 0, self.stderr)
                self.assertEqual(out["os"], want_os)
                self.assertEqual(out["image"], want_image)
                self.assertRegex(out["variant"], r"^[0-9a-f]{16}$")

    def archives_case(self, debs: dict[str, bytes], installed: str | None = None) -> tuple[int, dict[str, str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            for name, content in debs.items():
                with open(os.path.join(archives, name), "wb") as f:
                    f.write(content)
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED if installed is None else installed)
            return code, out, sorted(os.listdir(archives))

    def test_prunes_archives_no_installed_package_names(self) -> None:
        code, out, left = self.archives_case(
            {
                "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb": b"a",
                "acpid_1%3a2.0.33-1ubuntu1_amd64.deb": b"b",
                "old-pkg_1.0-1_amd64.deb": b"c",
                "gir1.2-atk-1.0_2.60.3-0ubuntu1_amd64v3.deb": b"d",
                "not an archive name.deb": b"e",
            }
        )
        self.assertEqual(code, 0, self.stderr)
        self.assertEqual(left, ["acpid_1%3a2.0.33-1ubuntu1_amd64.deb", "gir1.2-atk-1.0_2.60.4-0ubuntu0.1_amd64v3.deb"])
        self.assertEqual(out, {"debs": "2"})

    def test_empty_install_listing_refused(self) -> None:
        code, out, _left = self.archives_case({"acpid_1%3a2.0.33-1ubuntu1_amd64.deb": b"b"}, installed="")
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("listed no installed package", self.stderr)

    def test_symlinked_archive_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            target = os.path.join(tmp, "real")
            open(target, "wb").close()
            os.symlink(target, os.path.join(archives, "acpid_1%3a2.0.33-1ubuntu1_amd64.deb"))
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("is not a regular file", self.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root reads a mode-000 file")
    def test_unreadable_archive_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            path = os.path.join(archives, "acpid_1%3a2.0.33-1ubuntu1_amd64.deb")
            open(path, "wb").close()
            os.chmod(path, 0)
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED)
            os.chmod(path, 0o644)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("is not readable by the runner user", self.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root lists a mode-000 directory")
    def test_unlistable_archive_directory_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archives = os.path.join(tmp, "apt-archives")
            os.makedirs(archives)
            os.chmod(archives, 0o300)
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": archives}, tmp, self._INSTALLED)
            os.chmod(archives, 0o755)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})
        self.assertIn("not listable by the runner user", self.stderr)

    def test_missing_archive_directory_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out = self.run_step("apt-archives", {"ARCHIVES_DIR": os.path.join(tmp, "absent")}, tmp, self._INSTALLED)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, {})


class TestModuleConstantsDefinedOnce(unittest.TestCase):
    """A module-level constant of the verifier is bound once over every one
    of its sources: a second binding silently overrides the first for every
    reader, and a second module binding it is a second source of truth."""

    # Each check module's registry rows (`registry.rows` reads one per module).
    PER_MODULE = frozenset({"CHECKS"})

    def test_no_constant_bound_twice(self) -> None:
        import ast

        PER_MODULE = self.PER_MODULE
        seen: dict[str, str] = {}
        twice: list[str] = []
        for name, path in verifier_sources():
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in tree.body:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
                for t in targets:
                    if isinstance(t, ast.Name) and t.id.lstrip("_").isupper():
                        at = f"{name}:{node.lineno}"
                        key = f"{name}:{t.id}" if t.id in PER_MODULE else t.id
                        if key in seen:
                            twice.append(f"{t.id} ({seen[key]} and {at})")
                        seen.setdefault(key, at)
        self.assertEqual(twice, [])


class TestBrowserE2eRunScriptParity(unittest.TestCase):
    """`tools/scripts/browser-e2e/run.sh` serves every app the `browser-e2e`
    job serves, on the port the job gives it, and builds every browser bundle
    the job builds, so a local run drives every spec the job runs."""

    REPO = os.path.dirname(os.path.dirname(HERE))

    def _job(self) -> dict:
        import yaml

        with open(os.path.join(self.REPO, ".github", "workflows", "ci.yml")) as f:
            workflow = yaml.safe_load(f)
        return workflow["jobs"]["browser-e2e"]

    def _run_sh(self) -> str:
        with open(os.path.join(self.REPO, "tools", "scripts", "browser-e2e", "run.sh")) as f:
            return f.read()

    def test_run_sh_serves_every_job_app_on_its_port(self) -> None:
        import re

        job = self._job()
        run_sh = self._run_sh()
        ports = {k: str(v) for k, v in job["env"].items() if re.fullmatch(r"IPE_[A-Z_]+_PORT", k)}
        self.assertGreaterEqual(len(ports), 4, ports)
        for key, port in ports.items():
            exported = re.search(r'^export %s="\$(\w+)"$' % key, run_sh, re.M)
            self.assertIsNotNone(exported, "run.sh exports no %s" % key)
            assert exported is not None
            default = re.search(
                r'^%s="\$\{\d+:-(\d+)\}"$' % exported.group(1), run_sh, re.M
            )
            self.assertIsNotNone(default, "run.sh gives %s no default port" % key)
            assert default is not None
            self.assertEqual(default.group(1), port, key)
            served = re.search(r'^serve ([\w-]+) "\$%s"$' % exported.group(1), run_sh, re.M)
            self.assertIsNotNone(served, "run.sh serves nothing on %s" % key)
        built = set()
        for step in job["steps"]:
            built.update(re.findall(r"examples/shapes/web/([\w-]+)(?=[\s\"'])", str(step.get("run", ""))))
        served_apps = set(re.findall(r'^(?:serve|bundle_client) ([\w-]+)\b', run_sh, re.M))
        self.assertTrue(built, "the job builds no example app")
        self.assertEqual(served_apps, built)


class TestPhaseVerdictScopes(unittest.TestCase):
    """The phase-verdict action's own script: a needed job may skip only where
    the phase or that job's own scope flag is off, and a malformed `scopes`
    list fails it."""

    @classmethod
    def setUpClass(cls) -> None:
        path = os.path.join(os.path.dirname(HERE), "actions", "phase-verdict", "action.yml")
        with open(path, encoding="utf-8") as fh:
            doc = strict_yaml.safe_load(fh)
        steps = doc["runs"]["steps"]
        assert len(steps) == 1, steps
        cls.script = steps[0]["run"]

    def verdict(self, results: str, *, tier: str = "true", scope: str = "true", scopes: str = "", event: str = "merge_group") -> int:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_EVENT_NAME": event,
            "RESULTS": results,
            "PHASE": "tests",
            "TIER": tier,
            "SCOPE": scope,
            "SCOPES": scopes,
        }
        done = subprocess.run(["bash", "-c", self.script], env=env, capture_output=True, timeout=30, check=False)
        return done.returncode

    def test_every_job_succeeding_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success a=success b=success"), 0)

    def test_skip_under_an_on_scope_fails(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=success b=skipped"), 0)

    def test_skip_under_an_off_scope_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success a=skipped", scope="false"), 0)

    def test_failure_fails_even_off_scope(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=failure", scope="false"), 0)

    def test_narrowed_job_skipping_on_its_off_scope_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success a=success m=skipped", scopes="m=false"), 0)

    def test_narrowed_job_skipping_on_its_on_scope_fails(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=success m=skipped", scopes="m=true"), 0)

    def test_narrowed_job_on_scope_beats_an_off_aggregate_scope(self) -> None:
        self.assertNotEqual(self.verdict("changes=success a=skipped m=skipped", scope="false", scopes="m=true"), 0)

    def test_off_phase_skip_passes(self) -> None:
        self.assertEqual(self.verdict("changes=success m=skipped", tier="false", scopes="m=true", event="pull_request"), 0)

    def test_malformed_scopes_fail(self) -> None:
        for scopes in ("m", "=true", "m=maybe", "m=", "changes=true", "m=true m=false", "x=true"):
            with self.subTest(scopes=scopes):
                self.assertNotEqual(self.verdict("changes=success a=success m=success", scopes=scopes), 0)
