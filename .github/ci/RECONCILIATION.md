# CI required-set reconciliation

The status checks `main` requires are **derived from** `ci/check-manifest.yml`:
one `{context, integration_id}` pair per `gate` and `gate-external` entry,
sorted by context. `ci/check_required_set.py` is the one derivation;
`ci/required-set.json` is its committed output, written by
`ci/generate_wiring.py --write`, in the exact shape of a ruleset's
`required_status_checks` parameter.

`integration_id` pins which GitHub App may satisfy a required check. A `gate`
is posted by a workflow, so it carries the GitHub Actions app id
(`GITHUB_ACTIONS_APP_ID` in `check_required_set.py`). A `gate-external` entry
names the app that posts it in its own `integration_id`; no other entry may
declare one. A required check with no integration is satisfied by a status
any app — or any token holding `statuses: write` — posts under that name, so
the pair, not the name, is what every comparison below checks.

## Where the set is enforced

| Boundary | Compares | Runs |
|----------|----------|------|
| `verify-manifest.py` check 4 | manifest ⇄ `required-set.json` | `artifact-guard`, the local gate |
| `check_required_set.py` | manifest ⇄ `required-set.json` | `artifact-guard` |
| `generate_wiring.py --check` | manifest ⇄ `required-set.json`, byte for byte | `artifact-guard`, the local gate |
| `check_required_set.py --fetch` | manifest ⇄ the live ruleset | `ruleset-drift` job in `ci.yml` |
| `check_required_set.py --fetch-admin` | manifest ⇄ the live ruleset, `bypass_actors` included | `ruleset-admin-read` job in `ruleset-admin-read.yml`, nightly |

The live ruleset is `main-protection` (`RULESET_ID` in
`check_required_set.py`). `--fetch` parses it into a closed `Ruleset`: every
key the API returns is examined and pinned or named as display metadata, and
any other key, rule type, or rule parameter is refused. It must be an active
branch ruleset on `~DEFAULT_BRANCH` with no exclusions, carrying `deletion`,
`non_fast_forward`, `pull_request`, `merge_queue`, and
`required_status_checks` once each: the pull-request rule and the queue with
every setting equal to `PULL_REQUEST` and `MERGE_QUEUE` in
`check_required_set.py`, the last with pairs equal to the
derived set in both directions.
`current_user_can_bypass`, when returned, must be `never`.

GitHub returns `bypass_actors` only to a ruleset admin, and the workflow token
is not one. `--fetch` refuses a non-empty list when it sees one; the proof
that no bypass actor exists is an admin read, which refuses a ruleset body
without the list. `--fetch-admin` is that read: `ruleset-admin-read.yml` runs
it nightly with the `RULESET_READ_TOKEN` secret (a fine-grained token; its
permissions are in the one-time setup below). It fails closed when the token
is absent or empty, when the body lacks `bypass_actors` (the token cannot see
them), when the list is non-empty, or when the pairs differ from the derived
set.

The token is a secret of the `ruleset-admin-read` environment
(`ADMIN_READ_ENVIRONMENT` in `check_required_set.py`), whose
deployment-branch policy admits `main` alone. That policy is the guarantee:
GitHub hands the token to no run of any other ref, so a branch that edits the
workflow to add a `pull_request` or `push` trigger runs with an empty token,
and neither its pull-request run nor its merge-queue run can read it.
`--fetch-admin` first reads the environment
(`GET repos/{repo}/environments/ruleset-admin-read` and its
`deployment-branch-policies`) and fails closed unless its policy is custom
branch policies of exactly the branch `main`. Protected-branches mode is
refused: without a classic protection rule it lets every branch deploy. An
admin read (the environment or the ruleset) GitHub refuses with 401, 403 or
404 fails closed saying what the status means for the token: 401 an invalid or
expired token; 403 a missing permission (named) or an exhausted rate limit;
404 a missing permission (named) or a missing resource. A server error, an
off-origin redirect, an oversized or malformed body, or a network failure fails
closed saying only what failed.
Defence in depth under the policy, `verify-manifest.py` check 8 refuses the
secret in a workflow triggering on anything but `schedule`, the
secret or the environment in any job but `ruleset-admin-read.yml`'s
`ruleset-admin-read`, and a job environment whose name is computed at run
time. Check 8 runs on the change, after that change's own runs, so it alone
cannot keep the token from a same-repository branch. Recover a red run with
`gh run rerun`. An owner's `--live` read (step 3) is the same admin check at
reconciliation time.

### One-time setup of the admin-read environment

An owner does this once, before the first scheduled run:

1. Create the environment `ruleset-admin-read` (Settings → Environments) with
   deployment branches set to selected branches, with one branch rule naming
   exactly `main` (the protected-branches setting is refused), and with
   "Allow administrators to bypass configured protection rules" unchecked
   (an administrator bypass is refused).
2. Add `RULESET_READ_TOKEN` to it as an environment secret: a fine-grained
   token on this repository with exactly the repository permissions
   `Administration: read` and `Actions: read` (`ADMIN_READ_TOKEN_PERMISSIONS`
   in `check_required_set.py`). The first reads the ruleset, `bypass_actors`
   included; the second reads the environment and its deployment-branch
   policies. Without either, `--fetch-admin` cannot prove its claim and fails
   closed.
3. Delete the repository-level `RULESET_READ_TOKEN` secret, so no job outside
   the environment can reach it.

A key GitHub adds to the response turns `ruleset-drift` red until this check
examines it. `ruleset-drift` is `informational`: its red reaches the
`ci-health` surface and holds no merge, since only the repository owner can
reconcile the ruleset. On a pull request it flags a required-set change the
ruleset has not taken yet. `ruleset-admin-read` is a `nightly-gate`: a red
nightly makes the required `nightly-green` context hold every merge, and
`ci-health` surfaces its red.

`strict_required_status_checks_policy` ("require branches to be up to date")
is pinned `false` and `do_not_enforce_on_create` is pinned `false`. The strict
policy stays off because the `ALLGREEN` merge queue already runs the required
checks on the combined tree of each queued change, which is the property the
strict policy would buy; the queue's grouping is pinned for that reason.

## The pull-request and merge-queue settings

`MERGE_QUEUE` in `check_required_set.py` pins all seven parameters of the
ruleset's `merge_queue` rule, each with its reason. The parse refuses a live
queue with a parameter missing, an unknown one, a different JSON type, or a
different value, so `--fetch`, `--fetch-admin` and `--live` all turn red on a
queue setting changed by hand. The rule's `parameters` in the PUT body are
exactly this block (`test_check_required_set.py` proves it equals
`MERGE_QUEUE`):

```json
{
  "merge_method": "SQUASH",
  "max_entries_to_build": 5,
  "min_entries_to_merge": 1,
  "max_entries_to_merge": 5,
  "min_entries_to_merge_wait_minutes": 5,
  "grouping_strategy": "ALLGREEN",
  "check_response_timeout_minutes": 240
}
```

`PULL_REQUEST` pins the `pull_request` rule's nine parameters the same way, so
a review protection switched off by hand (thread resolution, stale-review
dismissal) is refused rather than passing typed. Its `parameters` in the PUT
body are exactly this block:

```json
{
  "required_approving_review_count": 0,
  "dismiss_stale_reviews_on_push": true,
  "required_reviewers": [],
  "require_code_owner_review": false,
  "dismissal_restriction": {"enabled": false, "allowed_actors": []},
  "require_last_push_approval": false,
  "required_review_thread_resolution": true,
  "require_extra_approval_for_unattributed_changes": true,
  "allowed_merge_methods": ["merge", "squash", "rebase"]
}
```

To change a setting, edit its table (`PINNED_RULES` names both) and its block
in one change; once it merges, the owner applies it with the `PUT` of step 3
below, whose `--render-put` sets each pinned rule's parameters to its table as
it sets the required pairs to `required-set.json`. Until the `PUT`,
`ruleset-drift` is red.

## Changing the required set

1. Change the entry's disposition in `ci/check-manifest.yml`.
2. `python3 .github/ci/generate_wiring.py --write` and commit the result
   with the manifest change.
3. The repository owner applies the set to the live ruleset. Editing a
   ruleset is a security-relevant change, so no workflow token does it:

   ```bash
   repo=ipe-lang/compiler
   id=$(python3 -c 'import sys; sys.path.insert(0, ".github/ci"); import check_required_set as c; print(c.RULESET_ID)')
   gh api "repos/$repo/rulesets/$id" > /tmp/rs.json
   python3 .github/ci/check_required_set.py --render-put /tmp/rs.json > /tmp/rs-new.json
   gh api -X PUT "repos/$repo/rulesets/$id" --input /tmp/rs-new.json
   python3 .github/ci/check_required_set.py --live <(gh api "repos/$repo/rulesets/$id")
   ```

   `--render-put` sets the pinned rules' settings to `PINNED_RULES`, then
   refuses a live body the closed `Ruleset` parse refuses (an unexamined key,
   rule or parameter, a bypass actor) and a
   `required-set.json` that differs from the manifest, printing nothing; it
   prints the body only once that body, re-parsed, requires exactly
   `required-set.json`. Review `/tmp/rs-new.json` before the `PUT`: it
   rewrites the whole ruleset. No workflow runs `--render-put` or
   `generate_wiring.py --write` (`MAINTAINER_TOOLS` in `verify-manifest.py`).

## Break glass: a red nightly that only a merge can fix

`nightly-green` holds every merge while a nightly run it requires is red.
When that run is red because of a defect in the tree on `main` (a workflow,
a `.github/ci/` tool, or the manifest) rather than in the ruleset, a token,
or the code under test, the fix must merge before the next run can go green,
and `nightly-green` holds that merge. `gh run rerun` does not help: a re-run
keeps the run's `created_at`, so it re-judges the same tree and never
refreshes the run's age. The repository owner breaks the loop:

1. On the fix's tree, prove the live ruleset matches it:
   `python3 .github/ci/check_required_set.py --live <(gh api "repos/ipe-lang/compiler/rulesets/$id")`
   (`$id` as in step 3 above). Stop if it is red.
2. Remove `nightly-green` from the ruleset's required status checks (the
   `PUT` of step 3, with that one pair dropped).
3. Merge the fix through the merge queue.
4. Restore `nightly-green` (the `PUT` of step 3 with `required-set.json`
   unchanged) and re-run the `--live` read of step 3; it must report a match.
   The next nightly run on `main` then proves the fix.

## Contexts outside the required set

- `nightly-gate` contexts run on the nightly full gate, not per change; a red
  one blocks the next merge through `nightly-green`.
- `informational` contexts never block; `ci-health` surfaces a red one.
- `windows-static` and `freebsd-cross` (`static.yml`) set
  `continue-on-error: true`, so a red reports green even to `ci-health`.
  Dropping `continue-on-error` is the fix; it is the `release` owner's.
- The macOS (Seatbelt), Windows and FreeBSD admission jail proofs
  (`admission-sandbox.yml`) and the macOS WASI preopen confinement proof
  (`wasi-confinement-macos`) are `nightly-gate` contexts: they run after the
  merge, and a red one blocks every merge through `nightly-green`. The Linux
  x64 and arm64 admission jails and the Linux x64 Tier-2 jail are per-change
  proofs inside the required set; the arm64 Tier-2 refuse-to-certify proof is
  a `nightly-gate` context.
- The macOS, Windows and FreeBSD Tier-2 build and run jails are not CI
  contexts: they need a real-OS substrate a GitHub-hosted runner lacks, so
  their containment is verified by the release checklist.
