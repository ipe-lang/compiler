#!/usr/bin/env python3
"""Drift gate for the CI check-disposition SSOT (ci/check-manifest.yml).

Fails (exit 1) when the manifest and reality disagree, so no check can exist
without a declared disposition and no `gate` can silently lose its producer.

Checks performed
  0. One typed load: `WorkflowSet.load` parses every workflow once into typed
     jobs, `needs:` (`JobNeeds`) and `permissions:`; every check reads that
     load, never the file. A shape it cannot type (a non-mapping document or
     job, a `needs:` of `''`, `false`, `0`, `[]`, `null`, a non-string,
     duplicate or unknown member, malformed `permissions:`) is a typed
     `ManifestError` refusal, never "no needs". Every workflow declares a
     top-level `permissions:`. No `permissions:` value, at any level of any
     workflow, is `write-all` or grants `statuses`/`checks` write (a token
     that could forge a required context); every other write grant is a
     `WRITE_GRANTS` row, and a row nothing grants is refused as stale.
  1. Every status context produced by .github/workflows/*.yml or *.yaml
     (matrix legs expanded) is present in the manifest.  An unclassified
     check is the exact "silent advisory red" this SSOT exists to forbid.
  2. Manifest self-consistency:
       - a known disposition (gate | nightly-gate | informational | delete);
       - `informational` entries name an `owner`;
       - an entry that `guards` a Security/Soundness/SEAL invariant is NOT
         `informational` (§0/§1/§3: a guarantee may not sit in an un-gated bucket);
       - a `gate`/`nightly-gate` entry has a producer workflow that exists;
       - a `delete` entry has no producer (an orphan), else it is a live check;
       - typed references (`ManifestEntry`): an entry's producer is the
         workflow that produces its context (so check 8's producer set is
         derived); a classified context is produced by its producer unless
         `internal`; a `delete` context is produced nowhere; `aggregates:`
         names job ids of the producer, never context names, and equals the
         aggregator job's `needs:` minus `changes` in both directions under an
         `if: always()` aggregator;
       - a context's stem (its name without the ` (…)` matrix suffix) names
         one job across every workflow, plumbing included; within one
         workflow several jobs may share a stem only when every context of
         it is suffixed.
  1c. A required context reads green only if its deciding step ran (GitHub
      reports a skipped job or step as passing). Over every job reporting a
      gate/gate-external/nightly-gate context (its producer, or a job its
      entry aggregates) and that job's transitive `needs`: the job `if:` is a
      closed `JobGuard` (none; `always()` on a phase verdict over exactly its
      needs; a phase conjunction of `changes` outputs; `pull_request` only),
      and every step `if:` a closed `StepGuard` (none; `always()`;
      release-only run/no-op; a classifier output's `!= 'false'` run form
      paired with its `== 'false'` no-op, read from an earlier
      `change_class.py` step of that scope; a needed job's success; on a
      step that saves a cache, `github.ref == 'refs/heads/main'` conjoined
      with at most a classifier run form and an earlier `actions/cache`
      step's `cache-hit != 'true'` — a skipped save decides nothing). A
      reporting job holds a decider under a guard whose absent input means
      run: a VERDICT `TOOL_INVOCATIONS` row, the phase verdict, a command a
      `local:` block mirrors, or the one script step its `INLINE_DECIDERS`
      row names (a non-empty `run:` script, or a non-empty `with.run`
      script through an action a `SCRIPT_ACTIONS` row admits by exact pinned
      `uses:` and `with:` inputs). No such job carries a job-level
      `continue-on-error:` (it reports a failed run as passing). Every step
      of a reporting job that runs a mirrored command (as the mirror reads
      its lines, or as `shell_lex` reads its commands) exits non-zero when
      that command fails and runs it as its `local:` twin does: no
      `continue-on-error:`; the commands bash reads are the mirror's lines,
      word for word and in order, and each is mirrored (no `set +e`, `trap`,
      `exit`, separator, redirection, subshell, or a comment continuation or
      quote hiding a line from the mirror); several commands run under
      `bash` (explicit, or the default on an Ubuntu or macOS runner); and
      every env key of its workflow, job and step scope holds a
      `MIRRORED_STEP_ENV` value. `KNOWN_SKIP_AS_PASS` names, with the
      reason, a required job that skips as pass; a row of any of these
      tables that no longer applies is refused as stale.
  1d. Every `.github/ci` tool a workflow step runs is a (tool, argv) pair
      `TOOL_INVOCATIONS` lists, never a `MAINTAINER_TOOLS` invocation, and
      every listed pair is run by some step (a stale row is refused).
  3. Fail-closed dependency surfacing: GitHub reports a job whose `needs`
     failed as SKIPPED, and a skipped required check counts as passing.  So
     every job a gate transitively `needs` must itself surface in a gate (its
     own context is a gate, or a gate `aggregates` it); likewise a
     nightly-gate's ancestors must surface in a gate or nightly-gate.  A
     status context produced by two jobs is refused outright — a required
     context must resolve to exactly one producer.
  4. Required-set derivation: `check_required_set.derive` accepts the
     manifest (a `gate-external` names its `integration_id`; no other entry
     does) and `ci/required-set.json` is exactly the derived
     `{context, integration_id}` set.  The live ruleset is compared by
     `check_required_set.py --fetch` (see `ci/RECONCILIATION.md`).
  5. `ci/deterministic-checks.json` — the SSOT of (job, check step) pairs
     consumed by ci.yml's `cancel-on-cheap-red` watcher — is well-formed (exact keys, non-empty strings with
     no surrounding whitespace, no duplicate job), its job set equals the
     watcher's `needs:`, and each pair's step is a `name:` of that job's steps
     in ci.yml.  Its `test_watchers` list (ci.yml tests-phase job ids, unique)
     generates the merge-group fail-fast watchers: ci.yml holds exactly one
     job `cancel-on-test-red-<id>` per listed producer and no other job of
     that prefix anywhere, each exactly `expected_test_watcher_steps`' shape —
     `needs: [changes, <id>]`, `if:` exactly `TEST_WATCHER_IF` (`failure()`
     and the `changes` merge-group marker), `actions: write` and
     `contents: read` only, a pinned sparse checkout of `rerun_policy.py`, the
     `--proven-test-red` proof step naming the producer's context, and a
     cancel step gated on the proof's exact `true`.  The classifier's leg
     rule over each producer's context picks exactly that producer's
     contexts, and `changes` publishes the marker as
     `MERGE_GROUP_OUTPUT_VALUE`.  Their write grants derive from the list.
  6. rustc wiring and cache hygiene: no job wraps or replaces rustc, so
     every build compiles with the pinned toolchain's own rustc and no cache
     stands between the source and the artifact a gate vouches for. Every
     local `./` `uses:` (step or composite step) is resolved on disk
     (action.yml, then action.yaml) under a normalized, byte-exact id; an
     unresolved, ambiguous, case-variant, non-composite, cyclic, or
     over-deep local action is refused, as is a job-level `uses:` (reusable
     workflow). Refused anywhere: an `env:` key naming a rustc wrapper or a
     rustc replacement at any scope; any `env:` value, `run:`, `shell:`,
     `defaults.run.shell`, or `with:` text naming one (or cargo's
     `rustc-wrapper` config spelling), or assembling its target through a
     GitHub Actions expression function (`format(`, `join(`, `toJSON(`, or
     `fromJSON(` over a literal; any letter case) instead of naming it
     literally; and a step running a `CACHE_WRITERS` action that is not held
     to saving only on `main` (an input pinned to `MAIN_ONLY_EXPR`, to
     `VM_CACHE_OFF`, a caching input absent, or an `if:` conjoining
     `github.ref == DEFAULT_BRANCH_REF`), or a subpath of a listed repo no
     row models, so every other ref restores `main`'s caches without
     evicting them; and such a saving step, direct or through a local
     composite, in a workflow with a trigger outside `CACHE_SAVE_TRIGGERS`
     (there `github.ref` is the default branch while the run handles a pull
     request's content), or in a job not proven to run on a
     `CACHE_SERVED_EVENTS` run (`pull_request`, `merge_group`): the
     workflow's triggers and the job's `if:` and `needs:` are evaluated per
     event (phase outputs and `github.event_name` resolved, other `changes`
     outputs unknown), and a condition outside that grammar is refused, so
     only the runs the cache store serves can fill it. Every workflow,
     manifest, and local action is loaded through `strict_yaml` (see that
     module), so a duplicate mapping key, a `<<` merge key, an anchor/alias,
     or an explicit tag — each legal to a plain YAML loader but resolved
     differently, or not at all, from what GitHub Actions runs — is refused
     rather than silently resolved. Malformed shapes are refused, never
skipped. Limits are listed on `check_workflow_steps`. Likewise mold is
     installed only through `./.github/actions/mold`, which checks the pinned
     release digest; a raw `rui314/setup-mold` reference is refused.
  7. CI inputs and runner command files, over the same traversal as check 6:
     every third-party `uses:` is pinned to a 40-hex commit SHA (a `docker://`
     reference, and every job `container:`/`services:` image, to a sha256
     digest); pip installs only as the one canonical command
     `CANONICAL_PIP_INSTALL` (`PIP_CONFIG_FILE=/dev/null`, `--isolated`,
     `--require-hashes --only-binary :all: -r` the hashed requirements file),
     parsed into a `PipInvocation` and compared whole, with every other
     `PIP_*` name, pip config file, and non-pip installer refused; and the
     runner env file is written only through
     `ci/github-env.sh`, called in a step's `run:` in its one canonical form
     with a bare `CI_JOB_*` key listed in `ci/github-env-allowlist.txt`. Every
     string key and value of every workflow, job, step, and local action is
     scanned by one matcher: any spelling (any case, `$VAR`, `${VAR}`,
     `env.VAR`, an env key) of GITHUB_ENV/PATH/STATE/OUTPUT/STEP_SUMMARY, their
     on-disk command files, or the legacy `::set-env`/`::add-path`/
     `::save-state`/`::set-output` commands is refused, save an append to
     GITHUB_OUTPUT/GITHUB_STEP_SUMMARY by its exact name; inside an expression
     the `github`/`env` contexts are read only through a literal `.name`
     that is not a command-file property (`github.env`, `github['env']`,
     `toJSON(github)` are refused); and `GITHUB_WORKSPACE` is only ever read,
     never assigned. Every `${{ }}` body is parsed by `gha_expr`'s typed
     grammar (a `}}` inside a string literal does not end it; a body outside
     the grammar is refused). A `shell:` (step or `defaults.run.shell`) is
     one of bash/pwsh/powershell, bare. In a step's `run:`, an expression
     holds no string literal and never abuts a shell variable name; no shell
     function or alias is defined; and pip is matched on quote-removed words
     (`shell_lex`). The integrity of `.github/ci/**` itself rests on an
     ordering rule: a step naming the tree is itself a closed pre-tool shape
     and runs only after steps of one (a content-pinned checkout or
     setup-python with a closed literal `with:` and no `env:`, the pinned
     Rust toolchain action with no `with:` over its pinned body and a closed
     `rust-toolchain.toml`, the pinned tool installer with an exact
     `name@X.Y.Z` of a named tool and `fallback: none`, the canonical
     pip install with no `env:`, a typed `ToolRun` of a file that exists
     under `.github/ci` in an invocation `TOOL_INVOCATIONS` lists, its words split only on bash's blanks
     `shell_lex.BLANKS`; any `timeout-minutes` a positive integer literal).
     The job is parsed once into a `ToolJob`: a literal GitHub-hosted Ubuntu
     runner (a fresh machine per job), job keys from one closed allowlist
     (`TOOL_JOB_KEYS`: no container, services, strategy, concurrency, or
     environment — save one keyed job's literal `ADMIN_ENVIRONMENT_JOBS`
     environment), every `env:` key at workflow, job, and tool-step scope
     drawn from one allowlist (`TOOL_ENV_ALLOWLIST`), and a masking key
     (`MASKING_KEYS`: `if:`, `continue-on-error:`) on a step or on the job
     only where every tool's `ToolRole` admits it (`ROLE_MASKING`): a
     verdict tool admits none, an advisory tool's step a literal
     `continue-on-error: true`, an output tool's terminal job an `if:`. A
     job whose tool admits no job masking (verdict, advisory) also admits no
     `needs:`, so no skipped ancestor can skip it. No `working-directory` anywhere names
     `.github`. A quote-removed scan refusing writes into the tree is
     defence in depth under that rule, not its proof. The ordering rule and
     that scan guard a checked-out tree, so neither's step half applies to a
     head-free workflow (`head_free`: one check 12a admits), whose workspace
     never holds a checkout (no `uses:` anywhere, no `git`) and whose every
     command is its own `run:` text; its tree-naming jobs are still held to
     the `ToolJob` job half as verdict jobs (no masking key, no `needs:`),
     and every other rule of this check still applies to them.
  8. Merge-queue safety: every producer of a `gate` context triggers on both
     `pull_request` and `merge_group`, else the queue waits forever on a
     required context no merge-group run reports.  A merge-group run gets the
     base repository's secrets and token, so every `merge_group`-triggered
     workflow must be secret-free (no `secrets` word in its raw text, nor in
     any key or string scalar once parsed, which decodes escapes), may also
     trigger on `pull_request_target` only when check 12 admits it, and must
     declare a top-level
     `permissions:` value with no `write` scope.  A job-level `write` scope is
     admitted only on a job whose `if:` has no `||` and has, among its
     `&&`-conjuncts at parenthesis depth 0, exactly
     `github.event_name == 'pull_request'`, or on a generated test watcher
     (check 5) whose `if:` is exactly `TEST_WATCHER_IF`.  A bare
     `github.event_name != 'pull_request'` full-tier test (either operand
     order) must be followed by `&& github.event_name != 'merge_group'`, so a
     merge-group run takes the PR tier rather than silently running the full
     tier; the canonical `changes` phase outputs (`PHASE_OUTPUTS`), which
     check 11 pins exactly, are the one exemption.
     A workflow naming a repository-admin secret (`SCHEDULE_ONLY_SECRETS`)
     triggers on `schedule` alone, and names it only inside its keyed job
     (`ADMIN_ENVIRONMENT_JOBS`), which declares exactly its literal
     environment. No other job declares that environment, nor an environment
     whose name is not a literal string. Every workflow reads a secret only
     by one literal name — `secrets.NAME` or `secrets['NAME']`, parsed, so
     escapes are decoded — never by a computed index, `secrets.*`, the bare
     context, or a non-mapping `secrets:` block (`inherit`); text outside the
     expression grammar may not mention `secrets`. A name scan is therefore
     complete: no spelling reaches a secret it does not see. The guarantee
     is the environment's deployment-branch policy (`main` only), which
     GitHub enforces; these rules are defence in depth under it, since a
     same-repository branch that edits the workflow runs its edit before
     this check can refuse it.
     Limit: this catches honest mistakes, not a hostile PR.  A merge-group run
     executes the workflow files of the queued commit, so a queued PR that
     edits `.github/**` runs its own edit with the base secrets.  The boundary
     is who may enqueue: only write-access maintainers, who review every
     `.github/**` diff before enqueueing.
  9. No release-only skip-as-pass: GitHub reports a skipped job as a passing
     status, so a `gate` context may go green only through an executed step.
     A `gate` producer's job-level `if:` may name `release_only` only as one
     top-level `||` disjunct `needs.<job>.outputs.release_only == 'true'`
     (forcing the job to run on a release-please PR), and such a job's first
     step must be the trivial-pass step: `if:` exactly that disjunct, with a
     `run:`.  Any other mention (`!= 'true'`, a negation, an `&&`-conjunct,
     an unparseable expression) is refused, as is the release-only disjunct
     with no leading trivial-pass step (every step skipped also reports a
     pass).  GitHub resolves context properties case-insensitively, so the
     name is matched without case, and a job output that re-exports
     `release_only` (to any depth) counts as `release_only`.  A `gate`
     producer whose every step carries an `if:` is held to the same
     trivial-pass shape whatever the steps test, since its steps can all skip.
  10. Fast gate first: in ci.yml, every heavy test-shard job (a matrix job
      that downloads the `nextest-archive` artifact; `test-run` and `e2e` must
      be among them) `needs` every fast deterministic gate (FAST_GATES), and
      its `if:` calls no status function (`always()`, `failure()`,
      `cancelled()`) that would start it behind a red need.  Each fast gate is
      a single unexpanded ci.yml job, a manifest `gate`, and `needs` nothing
      but `changes`, so it stays fast.  A format, lint, lock or panic-scan red
      therefore never launches the heavy tier on any event or fork.
  11. CI phases (contributing guide, "CI phases"): in every
      `merge_group`-triggered workflow with a `changes` job, each job runs in
      exactly one phase.  `changes` runs on every event and publishes the
      phase outputs `cheap`, `tests`, `post_merge` spelled exactly as
      `PHASE_OUTPUTS`, generated from `PHASE_EXCLUDES` (the events each phase
      skips: cheap skips `push`, tests skips `pull_request` and `push`,
      post_merge skips `pull_request` and `merge_group`).  Every other job is
      unconditional (no `needs:`, no `if:`), a phase verdict, or a work job
      whose `if:` is one `&&`-conjunction holding exactly one phase marker
      (`needs.changes.outputs.<phase> == 'true'`, or `github.event_name ==
      'pull_request'` for a PR-only job), plus on a cheap job at most the
      `|| needs.changes.outputs.release_only == 'true'` disjunct; no other
      conjunct names the event or reads the merge-group marker, which only a
      generated test watcher (check 5) reads, through its exact
      `TEST_WATCHER_IF`, and which places it in a merge-group-only phase.  A job needs only jobs that run on every event
      it runs on, and never a verdict.  A skipped required check reads as
      passing, so a tests or post_merge work job never reports a `gate`
      context: it reports through a phase verdict, a job whose `if:` is
      exactly `always()`, whose `needs:` are `changes` then each aggregated
      job once, whose first two steps are the pinned sparse checkout and
      `uses: ./.github/actions/phase-verdict` (unmasked: no step or job
      `continue-on-error:`, no `env:`), whose `results` lists one
      `job=${{ needs.job.result }}` pair per need in order, whose `tier` is
      its phase's output and `scope` one scope output, and each of whose
      aggregated jobs has `if:` exactly that phase and one declared scope
      output: `scope`, or another one its `scopes` pair
      (`job=${{ needs.changes.outputs.<own> }}`, in `needs:` order) hands the
      verdict.  The composite fails unless `changes` succeeded and the tier
      agrees with the event, fails on any failed or cancelled need or
      malformed `scopes`, and on an event of its phase fails on any skipped
      need whose own scope flag is on; a need skips only off-phase or out of
      its own scope.  Every tests-phase work job is a direct need of a phase
      verdict whose context is a `gate`, so a merge-queue red always blocks
      the merge; a tests-phase proof that is not to block runs post_merge.
  12. Gate integrity.  (a) A `pull_request_target` run holds the base
      repository's token beside a PR author's input, so every workflow
      triggering on it must provably run no head code: no `uses:` at step or
      job level (no checkout, no action at all), no `git`, no `gh` other
      than `gh api`, no `secrets` word, no word naming the PR head (`head`,
      `merge_commit_sha`, `refs/pull/`; any letter case, in the raw text, in
      any parsed key or scalar, or in its shell commands' quote-removed
      words, so `g""it` is `git`), no `${{ }}` expression other than
      `github.token`, and a top-level `permissions:` value with no `write`
      scope at the top or on any job.  A workflow (a) admits is head-free
      (`head_free`, the one predicate checks 7 and 8 read): its workspace
      never holds a checkout, so check 7's step ordering and write scan do
      not apply to it.  (b) `.github/CODEOWNERS` is the trust-root SSOT: it
      must parse under `trust_roots.py`'s accepted subset, every rule must
      match at least one tracked file, the trust-root machinery
      (`CODEOWNERS`, `trust_roots.py`, this verifier, `trust-root-diff.yml`)
      and every tracked file under `.github/` (workflows, actions, and the
      helpers the verifiers import) must be a trust root, every tracked
      script a workflow or local action names by path must be a trust root,
      and no second CODEOWNERS file may exist at the root or in `docs/`.  A
      workflow whose `on:` has no recognised shape but names
      `pull_request_target` is refused by (a).
      Limit: (a) is a text audit that catches honest mistakes (a fetch of
      head content spelled without a head word, such as a `curl` of a URL
      assembled at run time, is not seen, and check 7's head-free exemption
      rests on the same audit); a hostile edit to a workflow is a
      `.github/**` change, which (b) makes code-owned.
  13. Push and merge-group concurrency: GitHub keeps at most one queued run
      per concurrency group and replaces it when a newer run joins, whatever
      `cancel-in-progress` says, so a group two pushes to one branch share
      lets a newer commit discard an older one's run before it starts.  Every
      push-triggered workflow's workflow- and job-level `group` is evaluated
      for two pushes to the same branch (distinct `github.sha` and
      `github.run_id`) and must differ.  Every merge_group-triggered
      workflow's sites are evaluated for three merge-group runs (two on one
      queue ref with distinct `github.sha`/`github.run_id`, one on another
      ref; `github.head_ref`/`github.base_ref` unresolvable): the two refs'
      groups must differ, else the queue serializes; and a group the same-ref
      runs share must carry a `cancel-in-progress` (a YAML boolean or exactly
      one expression; absent is false) truthy under merge_group, else a
      re-queued run waits behind its stale one.  The evaluator reads string, boolean
      and null literals and a closed set of `github` properties with `==`,
      `!=`, `&&`, `||` and `!`; any other context, function, number literal
      or mixed-type comparison is refused.  `LATEST_WINS_PUSH_GROUPS` names the workflows whose run acts on the
      branch head it reads at run time, each with its reason, and every entry
      must be a push-triggered workflow.
  14. One lock per dependency graph: a tracked `Cargo.lock` other than the
      root one may resolve no path package (a workspace member or a path
      dependency) the root `Cargo.lock` also resolves, since two locks over
      one graph drift apart the first time an update rewrites only one of
      them.  Every Dependabot `cargo` directory is a literal path (no glob)
      holding a tracked `Cargo.lock` that passes that rule, and `/` is one of
      them, so every update lands in the lock that governs the graph.
  15. One `ipe` build: in ci.yml only `IPE_BUILD_PRODUCER` compiles the `ipe`
      package.  Every cargo command a job runs (its `run:` steps and those of
      each local composite action it `uses`) is read by
      `cargo_invocation`: its directory follows `working-directory`, job and
      workflow `defaults`, `cd`, subshells and `-C`; its selection is
      `-p`/`--package`, `--bin`, `--manifest-path`, `--workspace`/`--all`, or
      the package the directory holds (the virtual root, which has no
      `default-members`, selects every member).  A
      `build`/`run`/`rustc`/`install` selecting `ipe` in any other job is
      refused, as is a command this check cannot read (an unknown flag or
      subcommand, a package glob, `cargo` under an unread wrapper).  The
      producer must build it and upload `IPE_BUILD_ARTIFACTS`; a job that
      downloads one of them must list the producer in its own `needs:`.
      LIMIT: after a `cd` to a run-time path (a variable, `cd -`), or in a
      directory the checkout does not hold whose `Cargo.toml` its ignore
      rules reserve for build output (an emitted crate), the manifest is not
      known statically, so a command there that selects nothing by name is
      not attributed.
  16. Path-scoped coverage: a job whose `if:` reads a narrow
      `needs.changes.outputs.<scope>` (a `change_class.SCOPES` scope other
      than `code`) may skip on a PR only where that skip is proven harmless.
      Every package its cargo commands select (read as in check 15: by name,
      or by the member directory the command runs in or names) is closed
      over its path dependencies in the root `Cargo.lock` (dev ones
      included), and every tracked file under those crates' directories —
      plus every existing path a `../` string literal in them reaches — must
      force one of the job's scopes.  A scoped job that selects the whole
      workspace, selects by `--bin` alone, or runs a command or package spec
      this check cannot resolve, is refused.  Both `.yml` and `.yaml`
      workflows are read.  LIMIT: a path built at run time (a bare `"../.."`
      ancestor joined to a computed name, or no `../` literal at all), and a
      cargo command after a `cd` to a run-time path, are not seen.
  17. Drift checks see new files: no `run:` of a workflow (`.yml` or
      `.yaml`) or of a local composite action, and no manifest `local:`
      command, asserts regenerated output with a
      `git diff`/`diff-index`/`diff-files` carrying `--exit-code` or
      `--quiet`, which is blind to a file the generator writes that git does
      not track yet; `tools/scripts/generated-unchanged.sh` (tracked changes
      plus untracked files) is the one drift assertion.  Both spellings are
      read by `drift_assertion.parse`, the parser the PROSE guard shares.
      LIMIT: a `git diff` reached through an alias or a script is not seen.
  18. Dependabot PR budget: every `updates` entry declares its own integer
      `open-pull-requests-limit` of at least 1 (Dependabot's implicit
      default is 5, and 0 silently disables the ecosystem), and the limits
      summed over every entry's directories stay within
      `DEPENDABOT_OPEN_PR_BUDGET`, so update PRs cannot crowd the open-PR
      budget the merge queue is sized for.  LIMIT: security-update PRs obey
      Dependabot's own fixed ceiling, not this key, and are not bounded here.
  19. Workspace inheritance: every root `[workspace] members` entry (a
      literal path, no glob) sets `edition.workspace = true` and a `[lints]`
      table of only `workspace = true`, so the root edition and clippy policy
      govern it.  `WORKSPACE_INHERIT_EXEMPT` names the members that keep
      their own, each with its reason; an exempt member's literal edition
      must equal the workspace edition and it must carry its own `[lints]`
      table, and an entry that is no member or inherits anyway is refused.
  20. Every non-host test cell is run by the job that claims it: each cell of
      `ci/test-claims.yml` (read by `claims_table.load_cells`) is claimed by
      exactly one workflow step, in its `owner` job, read once into a
      `ClaimRun`.  The step's whole `run:` is `cargo test … | python3
      tools/scripts/wasm-test/wasm_test_count.py N`, with no workflow
      expression, `N` the cell's `expect_tests`, every word a
      `shell_lex.LiteralWord` (no parameter expansion, glob, brace or tilde
      expansion, quote or backslash, so the argv is the words as written),
      and a bare `cargo` (no env assignment, wrapper, path or `+toolchain`)
      passing no `--`, `--config`, `-C`, `-Z` or `--manifest-path`.  The cargo side tests the
      cell: the platform as `--target`, the package by one `-p` (no
      `--workspace`), only `--lib` or only `--test <name>`, the cell's
      features, no filter and no `--no-run`.  The step runs under `shell:
      bash` (so `pipefail` holds), with no `continue-on-error` on it or its
      job, no `working-directory` on it and no `defaults.run` one on its job
      or workflow, no `container:` on its job (whose image env this check
      cannot read), and no `if:` beyond the release-only guard.  Its
      effective env (workflow, then job, then step `env:`, each a literal
      mapping) sets the platform's runner key to the runner, and otherwise
      only the `_CLAIM_ENV` keys at their admitted values — so no
      `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, per-target rustflags,
      `CARGO_HOME` or other key can add a `--cfg` that swaps a test at an
      equal count.  The checkout's `.cargo/config.toml` holds only the
      `_CLAIM_CONFIG_*` tables and keys, and every rustflags of its
      `[build]` and of a `[target]` table applying to the platform passes
      only cfg-neutral `-C` codegen options; a legacy `.cargo/config` is
      refused.  The owner job installs the runner through
      `taiki-e/install-action` at the `Cargo.lock` version before the claim
      step; every `wasm-bindgen` tool pin in any workflow names that
      version, and no step `cargo install`s the runner.  A count piped from
      a command that tests no cell is refused.  The owner job's own context,
      or an entry whose `aggregates:` names it, is a required `gate` or a
      `nightly-gate` of the manifest, produced by that workflow.  Any other cargo test run on a wasm32 `--target` in any job
      is refused as unclaimed.  LIMIT: a target set through
      `CARGO_BUILD_TARGET` rather than `--target` is not seen as a run; a
      cargo config above the checkout or under `$CARGO_HOME`, a `Cargo.toml`
      `[profile]`/`[patch]`, and a config or env an earlier step or action
      writes (`GITHUB_ENV`) are not read;
      `src/runtime/rust/tests/wasm_cell_scan.rs` proves the tree declares no
      test outside the claimed cells.
  21. Every CI-tooling refusal suite runs in a required job: each
      `.github/ci/test_*.py` is the whole `run:` of a step, exactly
      `python3 .github/ci/<suite>` (optionally `-v`), in a job reporting a
      `gate` context of its own producer workflow.  The job carries no
      `if:` (a skipped required check reads as passing), and neither it
      nor the step carries `continue-on-error`; the step carries no `if:`
      and no `working-directory`.  A suite no required job runs is refused,
      so a refusal test cannot exist yet be advisory.  LIMIT: a suite
      outside `.github/ci/` is not inventoried.
  22. Every cargo feature is compiled by a required job: each `[features]`
      key of every workspace member is switched on by a cargo command of a
      required `ci.yml` job (one a `gate` entry produced by it names or
      aggregates; not behind a literal-false job `if:` or a job
      `continue-on-error`) in a step with no `if:` and no
      `continue-on-error`, at every local-action depth: check 11 governs job
      conditions only, and a step `if:` can skip the step while the job
      succeeds —
      through `--features`/`-F` (plain or `pkg/feat`), `--all-features`, a
      default feature, a feature another feature lists, or a
      `features = [..]` edge from a compiled member (a dev-dependency edge
      only when its crate's test targets are compiled; an optional edge
      never).  A misspelled `--features` value switches nothing on, so its
      feature stays uncovered and is refused; a command that names features
      and cannot be read is refused.  `FEATURE_COVERAGE_EXEMPT` names the
      members whose matrix another job owns (the runtime crate:
      `runtime-feature-combos`), with a refusal for a stale entry.  LIMIT: a
      `--workspace --exclude` run is not counted; `cfg(all(feature=a,
      not(feature=b)))` combinations are not enumerated.
  23. Release-target parity: ci.yml's merge-queue `release-targets-run`
      and release-targets.yml's nightly and dispatched
      `release-targets-native` and `release-targets-freebsd` check exactly
      what release.yml's `build` and `build-freebsd` build, and each of the
      five jobs is an allowlist, not a scan.  The `(os, target)` pairs of
      the two checking matrices, together, equal release.yml's (a target
      missing from every side, checked by both, or on another `os`, is
      refused), and release-targets.yml holds no leg on an `ubuntu-` runner,
      so every Linux target stays in the merge queue; each
      matrix leg holds exactly its keys (`os`, `target`, plus release.yml's
      `artifact` and `ext`), every value a literal string of the runner-label
      and target-triple grammar (`ext` empty or `.exe`).  A native job's
      first three steps are exactly: its checkout (commit-pinned; on
      release.yml's side `with: ref: ${{ needs.resolve-tag.outputs.tag }}`
      and nothing else, in a job that needs `resolve-tag`); `uses:
      ./.github/actions/release-target-toolchain` with `target: ${{
      matrix.target }}` and nothing else (the action caches nothing: a
      release-target check gains under a minute warm, CI-wide budget lost);
      and a `shell: bash` step whose `env` is exactly
      `TARGET: ${{ matrix.target }}` and whose `run` is exactly the one
      cargo line, `cargo <verb> --release --locked --features wasi_run
      --target "$TARGET" -p ipe -p ipe-ffi-inspector` (`check` in the
      checking workflows, `build` in release.yml).  A FreeBSD job's first
      two steps are exactly its checkout and the FreeBSD VM step (`prepare:
      pkg install -y rust`), whose `run` is exactly the cargo line without
      `--target` in release-targets.yml and opens with it in release.yml.
      The checking jobs run nothing else.  Each pinned step is compared key
      for key both ways,
      typed (`1` is not `true`, nor `'1'`), a `name` that is a literal string
      the one key set aside; the shared loader refuses a plain scalar YAML
      1.1 and 1.2 read differently (`yes`, `0x2`, `010`).  Every local
      action the shared step runs, it, `rust-toolchain-pinned` and
      `apt-install`, is pinned the same way: their inputs (descriptions
      aside) and their steps (names aside) are exactly the toolchain channel
      read from `rust-toolchain.toml`, the commit-pinned
      `dtolnay/rust-toolchain`, `rustc --version`, the commit-pinned
      `Swatinem/rust-cache`, and `apt-install` of `musl-tools` on a musl
      target, its one `run` text pinned line for line; nothing else runs
      before a cargo command.  The job keys are only `name`, `needs`, `if`,
      `timeout-minutes`, `strategy` (native jobs only, a boolean `fail-fast`
      and an `include` list) and `steps`, `runs-on` exactly `${{ matrix.os
      }}` or `ubuntu-latest`; the workflow keys are only `name`, `run-name`,
      `on`, `permissions`, `concurrency`, `jobs` and `env`, and each
      workflow's `env` is exactly its entries in the closed, value-pinned
      `ALLOWED_ENV_DIFFERENCES`, each named with its why.  The program a step
      runs is never read, so no spelling (a glob, an alias, a function, a
      `PATH` edit, a download) can reach the region: only the pinned text
      can.  After release.yml's cargo command, as defence in depth: the first
      step is each job's only checkout (`uses:` read with owner and repo
      case-folded, as GitHub reads them, in the job and its local actions
      alike), every `run` step names `shell: bash`, and a `cargo` or `rustc`
      word (as written, continuations joined, or as the shell reads it:
      `c""argo`, an `sh -c` body, `cargo-zigbuild`) is refused.
      release.yml's completeness `expected` list is exactly the artifacts
      its jobs publish.  Both release builds carry `--features
      wasi_run`, so the shipped `ipe` has the embedded WASI run its
      refusal text promises.
      LIMIT: `cargo check` does not link, so a link-time failure of a target
      is not seen; the FreeBSD toolchain is the VM's unpinned `pkg install
      rust`.  LIMIT: the internals of the third-party actions (checkout,
      rust-cache, the toolchain and VM actions) are not read: what they run,
      write to `$GITHUB_ENV`/`$GITHUB_PATH` or restore, and whether the VM
      shell stops on the cargo line's failure; rust-cache's `save-if` reads
      `github.ref`, so the cache a run restores depends on the event; a build
      script or proc-macro reading the environment or the runner is not
      proven absent.  LIMIT: steps after the cargo step (packaging, release
      VM lines after the cargo line) are unverified beyond the scans above
      and can replace or rebuild the shipped artifact (`curl -o dist/ipe`, a
      script, a compiler named at run time).  LIMIT: a job in release.yml
      outside the pinned set, or the publish job, can upload or replace an
      artifact under a shipped name.  LIMIT: a release run takes the local
      actions from the tag's checked-out tree, so a tag off main carries
      composite text that CI never verified.
  24. Every `with:` key is an input its pinned action declares, spelled
      byte-exactly.  Each step of a workflow and of every local action it
      reaches is read: a remote `owner/repo[/path]@<sha>` is checked against
      the record `action-metadata/<owner>/<repo>/<sha>.json` (owner and repo
      case-folded), which holds the raw git objects of the pinned commit,
      its trees down the subpath and its one `action.yml`/`action.yaml`;
      every object is re-hashed (`sha1("<type> <len>\\0" + data)`) and the
      walk from the pinned commit id is re-run, so a record not content-
      addressed to its pin is refused, as is one holding an object the walk
      does not reach, a key out of its schema, text other than the
      canonical form `--write` emits, or one past its ceilings.
      A local action is checked against its own `inputs`; `docker://` takes
      only `args` and `entrypoint`.  Refused: a key not declared (GitHub only
      warns, and the setting does nothing), a case variant of a declared
      input or two keys fold-equal, a non-string key, a required input with
      no default left out, a deprecated input passed, a pin with no record,
      a record no pin uses, a `SCRIPT_ACTIONS` or `CACHE_WRITERS` row naming
      an input its action does not declare, and a pinned action declaring an
      input whose folded name contains `cache` that no `CACHE_WRITERS` row
      covers, or one in neither `CACHE_WRITERS` nor `CACHE_FREE` (an
      unmodelled cache writer).  LIMIT: a `CACHE_FREE` row is a reviewed
      claim, not a proof; a `run:` step reaches the cache service only with
      the runtime token an action exports to it.  Records are written only by the maintainer
      tool `python3 .github/ci/action_metadata.py --write`, which fetches
      the pinned objects and proves them with the same walk.
      LIMIT: the pinned commit is read from the repository's fork network,
      so an impostor commit pushed to a fork resolves under the upstream
      name; the record proves the bytes at the pin, not who published them.
      LIMIT: an input declared but unread by the action's code (a
      deprecated-and-ignored one not marked `deprecationMessage`) is
      admitted.  LIMIT: git object ids are SHA-1 without collision
      detection here; a crafted collision under the pinned id is not seen.
  25. Every wasm32 (target, feature set) the runtime builds or tests is
      linted: ci.yml's `wasm-floor` job holds, for each
      `ci/test-claims.yml` cell whatever its owner, a `cargo clippy` with
      the cell's `-p`, its platform as `--target`, `--all-targets` and its
      effective feature set (the listed features plus the package's
      `[features].default` unless `--no-default-features`, compared as
      sets), and for each of its own `cargo build --target wasm32-*` a
      `cargo clippy` with the same package, target, features and
      default/all-features flags.  Each such clippy is the step's whole
      `run:`, passes exactly `-- -D warnings`, carries no `env:` and no
      `continue-on-error` (nor does the job), and no `if:` beyond the
      release-only guard; one that breaks any of these covers nothing and
      is refused.  So a rustc warning or clippy lint that fires only under
      a wasm32 cfg cannot merge.  LIMIT: native (target, feature) legs have
      no such check.
  26. Every host `cargo clippy` that can reach `ipe-runtime-rust` lints
      every target: each `cargo clippy` command of a workflow step's `run:`
      line (backslash continuations joined; `;`, `&&`, `||`, `|` split it
      into commands) and of a manifest entry's `local.run` carries
      `--all-targets` before `--`, unless it names only other packages
      (`-p X`, `-pX`, `--package X`, `--package=X`), excludes the runtime
      from a `--workspace`, or lints only `wasm32-*` targets.  A clippy
      naming no package reaches every workspace member, the runtime
      included.  A library-only host row leaves the runtime's test code
      unlinted under that row's cfg set, where it rots unseen; a wasm32
      row is a cross-target leg whose test sets check 25 holds.  A line
      naming `clippy` that `shlex` cannot split is refused.  LIMIT: a cargo
      reached through a variable or script is not read.
  27. Every apt package install runs `.github/actions/apt-install`, the one
      install that reads only the Ubuntu archive's own source files (so a
      third-party source the runner image configures can neither fail nor
      feed it), completes an interrupted dpkg, retries with a per-command
      time cap, repoints each failed attempt from whichever
      `*.archive.ubuntu.com` mirror the runner names to the next independent
      mirror (naming each source it repointed, warning with the hosts it
      found when none matched), and keeps a cached archive only when its
      size and SHA-256 (or SHA-512) equal the signed index's: no `run:` of a
      workflow (`.yml` or `.yaml`) or of another local composite action
      names an apt front end (`apt`, `apt-get`, `aptitude`, bare or under a
      path) as a word, as written or quote-removed (`ap""t-get`), in any
      position (a comment line included).  A file it cannot read is
      refused.  LIMIT: an apt reached through a variable, a script or a
      third-party action is not read.
  28. The dependency scan covers the release feature set: `deny.toml
      [graph]` names `full` and every feature of `release_build.
      RELEASE_FEATURE` in `features`, with `all-features` and
      `no-default-features` both literally `false`, and neither `targets`
      nor `exclude` (the judged graph is all-target and unpruned).  An
      unreadable `deny.toml`, an absent `[graph]` or a non-list `features`
      is refused, as is a top-level key outside `graph`, `advisories`,
      `licenses`, `bans`, `sources` and `output` (cargo-deny reads a
      top-level `targets`, `exclude` or `features` as graph scope) and a
      `[graph]` key outside `all-features`, `no-default-features`,
      `features` and `exclude-dev`.  The graph-level proof that every crate the release links
      is judged is `supply_chain_scope.py`.
  29. One advisory ignore set: the `RUSTSEC-` ids of `.cargo/audit.toml
      [advisories].ignore` equal those of `deny.toml [advisories].ignore`
      (each a string or a `{ id = .. }` table) plus `AUDIT_LOCKFILE_ONLY_
      IGNORES`, compared both ways and each side's extra ids named.
      cargo-audit judges every package a lockfile records, unactivated
      optional ones included, while cargo-deny judges the activated graph
      and (check 31) fails on an ignore it never meets; a lockfile-only id
      is therefore named once, with its package, and refused when
      `deny.toml` also ignores it or when its package is absent from the
      root `Cargo.lock` (the exemption outlived its package).  An entry of
      either list that is not a `RUSTSEC-YYYY-NNNN` id is refused, never
      skipped.
  30. The release feature spelling is live: every feature of
      `release_build.RELEASE_FEATURE` is a bare feature name (cargo's
      `[A-Za-z0-9_][A-Za-z0-9_+.-]*`, no `/`, `dep:` or `?`) that exactly
      one of `RELEASE_PACKAGES` declares in its `[features]`.  A
      `<pkg>/<feature>` spelling is refused because cargo binds it to a
      dependency keyed `<pkg>` when the package has one (`ipe`'s self
      dev-dependency is keyed `ipe`), and that edge is not in the release
      graph, so the shipped binary would lack the feature; a name two
      release packages declare would enable both.  The workspace members
      are read from `[workspace].members`; an unreadable manifest, a glob
      member or a release package that is no member is refused.  The
      graph-level proof is `supply_chain_scope.py`'s sentinel: `cargo tree
      -e normal,build` with the release features must list the engine.
  31. Every `cargo deny check` fails on a stale exemption: each such
      command a workflow `run:` or a manifest `local.run` names (`cargo
      deny` or `cargo-deny`, `check` among its words) carries `-D <code>`
      (or `--deny`, spaced or `=`) for every code of
      `DENY_STALE_EXEMPTION_CODES` — the cargo-deny diagnostics an ignore,
      skip, wrapper, bypass, license allowance or exception, or source
      allowance the judged graph never meets raises, a warning by default —
      and no `-A`/`--allow`/`-W`/`--warn` (which would re-level one).  At
      least one workflow runs such a command; a line naming `cargo deny`
      or `cargo-deny` that `shlex` cannot split is refused.  The
      `deny.toml` policy keeps these codes at warn level because `ipe
      audit` embeds it for a package's narrower graph, where most
      exemptions legitimately go unmet.
  32. The pinned dependency set is judged lockfile-wide on the required
      path, and every check reaches a surface.  (a) Some `gate` context's
      producer job runs `cargo audit` over the root `Cargo.lock` — the set
      every emitted project's lock is seeded from — as a step that runs
      whenever its job does: its keys are drawn from `name`, `id`, `run`
      and `timeout-minutes` only (no `if:`, `continue-on-error:`, `env:`,
      `shell:` or `working-directory:`), its `run:` is one line holding one
      command, exactly `cargo audit` with at most `--file Cargo.lock`
      (`--file=`, `-f`), and neither its job (no `continue-on-error:`) nor
      the job's or workflow's `defaults.run.working-directory` moves or
      masks it.  An audit in an `informational` or `nightly-gate` job does
      not count.  No `cargo audit` line of any workflow passes `--ignore`:
      an advisory is ignored only through `.cargo/audit.toml` (check 29).
      (b) Every `internal: true` entry's job is named in the `aggregates:`
      of another, non-internal entry of the same producer, else its result
      reaches no surface at all.
      (c) A context whose producer job runs a supply-chain judge (`cargo
      audit`, or `cargo deny` with `check`) guards Security, so it is never
      `informational`: its red is a shipped advisory, license or ban, and
      must reach the merge decision or the nightly verdict.  A judge is
      read in a step's `run:` and in an action's `with.run` script, on a
      line `shlex` cannot split as well (read whitespace-split), and as a
      `uses:` of a supply-chain judge action
      (`_SUPPLY_CHAIN_JUDGE_ACTIONS`).  The gating audit also carries
      `--deny warnings` (an unsound, unmaintained or yanked package fails
      it), its job carries no `if:` at all (a skipped required check reads
      as passing), and `.cargo/audit.toml` holds nothing but
      `[advisories].ignore`.
  33. deny.toml judges every dependency an emitted program can link, under
      consented licenses.  Every dependency edge a feature of
      `RUNTIME_MANIFEST` turns on (`dep:x`, an optional dependency, `x/f`,
      `x?/f`) is turned on by `[graph].features`.  `[advisories]` holds
      only `ignore`, `unsound` and `unmaintained`, the two scopes `"all"`
      (cargo-deny's default reports them for workspace members' direct
      dependencies only).  `[licenses].allow` equals `DENY_LICENSE_ALLOW`
      and the `[[licenses.exceptions]]` are one `{ crate, allow }` entry
      per crate equal to `DENY_LICENSE_EXCEPTIONS`: a license allowance is
      a maintainer decision recorded in both places.
  LIMIT (checks 15, 16, 20, 22): a cargo line is read as run, not proven
  to reach its step's exit status — `cargo .. || true`, an `exit 0` before
  it, `set +e`, `if ! cargo ..` or a pipeline without `pipefail` are not
  modelled — nor proven to run the toolchain's cargo — an earlier step's
  `$GITHUB_PATH` or `$GITHUB_ENV` write, a `cargo` shell function or alias,
  or a `shell:` that is not a shell.  Check 23 pins its cargo lines and
  every step before them instead (the one-line bash step stops on cargo's
  failure); its residue is the third-party LIMIT above.

Pure stdlib + PyYAML (already a CI dependency).  No network; check 12 runs
`git ls-files` locally to list tracked paths.
"""

from __future__ import annotations

import argparse
import dataclasses
import fnmatch
import glob
import json
import os
import enum
import posixpath
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, replace
from typing import NewType

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11; CI runs 3.11+
    import tomli as tomllib  # type: ignore[no-redef]

try:
    import yaml
except ImportError:  # pragma: no cover - CI always has PyYAML
    print("verify-manifest: PyYAML is required (pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strict_yaml  # noqa: E402  # the shared strict loader, SSOT for every YAML load below
import gha_expr  # noqa: E402  # the one GitHub Actions expression parser
import shell_lex  # noqa: E402  # the one quote-removing shell lexer
import change_class  # noqa: E402  # the path-scope classifier, SSOT for every scope's patterns
import trust_roots  # noqa: E402  # the CODEOWNERS trust-root parser, shared with trust-root-diff.yml
import drift_assertion  # noqa: E402  # the one drift-assertion parser, shared with change_class
import cargo_invocation  # noqa: E402  # the one cargo-invocation reader, checks 15 and 16
import check_required_set  # noqa: E402  # owns the admin-read environment's name
import claims_table  # noqa: E402  # the one reader of test-claims.yml, check 20
import action_metadata  # noqa: E402  # proven declared inputs of every pinned action, check 24
import rerun_policy  # noqa: E402  # the job-name leg rule the merge-group test watchers apply
import release_build  # noqa: E402  # the release feature set and packages, checks 23 and 28
import cache_keys  # noqa: E402  # the cache-writer table and key grammar, checks 6 and 24, shared with cache_budget

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Both extensions: a workflow (or, for check 6, a local composite action) is a
# workflow whichever suffix its YAML uses — a `*.yml`-only glob silently drops
# a `*.yaml` file from every check below it feeds.
WORKFLOW_GLOBS = (
    os.path.join(REPO_ROOT, "workflows", "*.yml"),
    os.path.join(REPO_ROOT, "workflows", "*.yaml"),
)
MANIFEST = os.path.join(REPO_ROOT, "ci", "check-manifest.yml")
DETERMINISTIC_CHECKS_FILE = os.path.join(REPO_ROOT, "ci", "deterministic-checks.json")
CANCEL_WATCHER_WORKFLOW = "ci.yml"
# Check 10: the fast deterministic gates every heavy test shard waits on, and
# the shard jobs the heavy-shard derivation must find.
FAST_GATE_WORKFLOW = "ci.yml"
FAST_GATES = ("fmt", "clippy", "manifest-lock-consistency", "panic-scan")
FAST_GATE_NEEDS_ALLOWED = frozenset({"changes"})
HEAVY_SHARD_ANCHORS = ("test-run", "e2e")
HEAVY_SHARD_ARTIFACT = "nextest-archive"
_STATUS_FN = re.compile(r"\b(always|failure|cancelled)\s*\(", re.IGNORECASE)
CANCEL_WATCHER_JOB_ID = "cancel-on-cheap-red"
# Merge-group fail-fast: `deterministic-checks.json`'s `test_watchers` lists
# the heavy tests-phase producers (ci.yml job ids). Each gets exactly one
# generated watcher job, `TEST_WATCHER_PREFIX + <id>`, whose whole shape
# `expected_test_watcher` pins: it starts only on a red need of a merge-group
# run and cancels only when `rerun_policy.py --proven-test-red` proves a
# failed leg of its producer is a test red.
TEST_WATCHERS_KEY = "test_watchers"
TEST_WATCHER_WORKFLOW = "ci.yml"
TEST_WATCHER_PREFIX = "cancel-on-test-red-"
MERGE_GROUP_OUTPUT = "merge_group"
MERGE_GROUP_OUTPUT_VALUE = "${{ github.event_name == 'merge_group' }}"
TEST_WATCHER_IF = f"failure() && needs.changes.outputs.{MERGE_GROUP_OUTPUT} == 'true'"
TEST_WATCHER_PERMISSIONS = {"actions": "write", "contents": "read"}
TEST_WATCHER_CHECKOUT_WITH = {
    "persist-credentials": False,
    "sparse-checkout": ".github/ci/rerun_policy.py\n",
    "sparse-checkout-cone-mode": False,
}
TEST_WATCHER_PROOF_ID = "proof"
TEST_WATCHER_CANCEL_IF = f"steps.{TEST_WATCHER_PROOF_ID}.outputs.cancel == 'true'"
TEST_WATCHER_PRODUCER_MARKER = "needs.changes.outputs.tests == 'true'"

# The ref every cache-writing step saves from (SSOT: `cache_keys`).
DEFAULT_BRANCH_REF = cache_keys.DEFAULT_BRANCH_REF
# mold is installed only by the local composite, which pins the release digest.
RAW_MOLD_ACTION_REPO = "rui314/setup-mold"
MOLD_COMPOSITE_USES = "./.github/actions/mold"
# The mold composite's one `run:` must verify the digest before it installs:
# every `case` arm pins a 64-hex digest (or refuses the arch), and the
# `sha256sum --check --strict` line precedes every `tar`/`ln` line.
MOLD_DIGEST_ARM_RE = re.compile(r"[a-z0-9_]+\)\s*digest=[0-9a-f]{64}\s*;;")
MOLD_VERIFY_LINE = "sha256sum --check --strict"
# `tar`/`ln` in command position: line start, after `sudo`, or after `|;&(`.
MOLD_INSTALL_WORD_RE = re.compile(r"(?:^|[|;&(]\s*|(?<![A-Za-z0-9_-])sudo\s+)(?:tar|ln)(?=\s)")
# `owner/repo` of a remote `uses:` — the repo segment ends at `@` (a ref) or
# `/` (a subpath), so `owner/repo/sub@ref` names the same action as
# `owner/repo@ref`.
USES_REPO_RE = re.compile(r"([^/@]+/[^/@]+)(?=[/@])")


def uses_action(uses: object, owner_repo: str) -> bool:
    """Whether a `uses:` value runs the remote action `owner_repo`, at any ref
    or subpath. GitHub reads owner and repo case-insensitively, so
    `Actions/Checkout@v4` is `actions/checkout`: every recogniser of a remote
    action goes through this one comparison."""
    if not isinstance(uses, str):
        return False
    m = USES_REPO_RE.match(uses.casefold())
    return m is not None and m[1] == owner_repo.casefold()
# No job wraps or replaces rustc. SSOT: every env-var name that hands rustc a
# wrapper.
RUSTC_WRAPPER_VAR = "RUSTC_WRAPPER"
RUSTC_WRAPPER_KEY_NAMES = (
    RUSTC_WRAPPER_VAR,
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
)
# SSOT: every env-var name that replaces rustc itself.
RUSTC_REPLACING_KEY_NAMES = ("RUSTC", "CARGO_BUILD_RUSTC")
RUSTC_WIRING_ENV_KEYS = frozenset(k.casefold() for k in RUSTC_WRAPPER_KEY_NAMES + RUSTC_REPLACING_KEY_NAMES)
# Loose refusal predicate over free text (`run:`, `shell:`, `defaults.run.
# shell`, `with:` and `env:` values): any wrapper key above; cargo's own
# `rustc-wrapper`/`rustc-workspace-wrapper` config spelling (`cargo --config
# build.rustc-wrapper=...`, a written `.cargo/config.toml`); a rustc-replacing
# key (`CARGO_BUILD_RUSTC` in any case, `RUSTC` as an upper-case word, `rustc`
# in any case and after any character — a printf `\n` escape included —
# directly followed by `=` or `:`). No `$GITHUB_ENV` is required — an inline
# `KEY=v cmd`, an `export`, a `shell: env KEY=v bash {0}`, or an `env:` value a
# `run:` later expands into a write wires rustc just as well. Over-strict by
# design: a refused false positive is cheap, a missed wiring is not.
RUSTC_WIRING_TEXT_RE = re.compile(
    "(?:" + "|".join(re.escape(k) for k in RUSTC_WRAPPER_KEY_NAMES) + ")"
    + r"|rustc[-_](?:workspace[-_])?wrapper"
    + r"|CARGO_BUILD_RUSTC"
    + r"|(?-i:(?<![A-Za-z0-9_])RUSTC(?![A-Za-z0-9_]))"
    + r"|rustc\s*[=:]",
    re.IGNORECASE,
)
# Check 7 — a third-party input is identified by content, never by a movable
# name: an action by its full commit SHA (a tag or branch can be re-pointed
# upstream), a docker image by its sha256 digest.
PINNED_REMOTE_USES_RE = action_metadata.PINNED_REMOTE_USES_RE
PINNED_DOCKER_USES_RE = re.compile(r"docker://[^\s@]+@sha256:[0-9a-f]{64}\Z")
PINNED_IMAGE_RE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
# Every spelling of a runner file-command target: the variables naming the
# env/path/state/output/summary files (`$VAR`, `${VAR}`, `env.VAR`,
# `$env:VAR`, a bare key — any substring, so a suffix never hides one), the
# runner's on-disk command files they point at, and the legacy stdout workflow
# commands (plus the switch that re-enables them). Any letter case: Windows env
# names fold. The `github` context spellings are matched separately, inside
# expressions only (`GITHUB_NAMED_CONTEXTS`).
RUNNER_FILE_TEXT_RE = re.compile(
    r"GITHUB_(?:ENV|PATH|STATE|OUTPUT|STEP_SUMMARY)"
    r"|_runner_file|set_env_|add_path_|save_state_|set_output_|step_summary_"
    r"|ACTIONS_ALLOW_UNSECURE_COMMANDS|::\s*(?:set-env|add-path|save-state|set-output)",
    re.IGNORECASE,
)
# The one sanctioned use of an output/summary file: appending to it by its exact
# upper-case name (bash `>> "$VAR"`/`>> "${VAR}"`/`>> $VAR`, pwsh `Out-File
# -FilePath $env:VAR`). Anything else naming it — an assignment, a parameter
# expansion that rewrites it (`${GITHUB_OUTPUT/output/env}`), an env key — is
# refused like the env/path files, so no alias can repoint it at them.
RUNNER_APPEND_ONLY_TARGET_RE = re.compile(
    r'>>\s*"\$(?P<q>GITHUB_(?:OUTPUT|STEP_SUMMARY))"'
    r'|>>\s*"\$\{(?P<b>GITHUB_(?:OUTPUT|STEP_SUMMARY))\}"'
    r"|>>\s*\$(?P<u>GITHUB_(?:OUTPUT|STEP_SUMMARY))(?=[\s;&|)]|\Z)"
    r"|-FilePath\s+\$env:(?P<p>GITHUB_(?:OUTPUT|STEP_SUMMARY))(?=[\s;|)]|\Z)"
)
# Inside a GitHub Actions expression (parsed by `gha_expr`, never scanned as
# text) the `github` and `env` contexts may only be read through a literal
# `.name`; the `github` properties naming runner command files are refused. A
# bracket index (`github['env']`), a `.*` filter, or the whole context
# (`toJSON(github)`) could reach those files under an assembled name, so each
# is refused too.
GITHUB_NAMED_CONTEXTS = frozenset({"github", "env"})
GITHUB_RUNNER_FILE_PROPS = frozenset({"env", "path", "state", "output", "step_summary"})
# The action whose `with.script` is JavaScript source the runner assembles
# from `${{ }}` expansion before it runs, a shell-text position like `run:`.
GITHUB_SCRIPT_REPO = "actions/github-script"
# Action inputs, by case-folded name and for every action, that hold a script
# the action hands to an interpreter (`vmactions/*-vm`'s `run`/`prepare` run
# under `sh` in the guest; `script`, `command`, `entrypoint`, `args` are the
# names other actions give the same role). A `${{ }}` in one is a shell-text
# splice, as in a `run:`.
ACTION_SHELL_INPUTS = frozenset(
    {"run", "prepare", "script", "command", "commands", "cmd", "shell", "entrypoint", "args"}
)
# The words that re-parse their arguments as shell syntax: bash `eval`, pwsh
# `Invoke-Expression` and its alias `iex` (case-folded).
EVAL_WORDS = frozenset({"eval", "invoke-expression", "iex"})
# `GITHUB_WORKSPACE` roots the helper and requirements paths, so it may only be
# read (`$GITHUB_WORKSPACE`, `${GITHUB_WORKSPACE}`, exact case), never assigned,
# defaulted (`${GITHUB_WORKSPACE:=x}`), exported, or set as an env key.
GITHUB_WORKSPACE_MENTION_RE = re.compile(r"GITHUB_WORKSPACE", re.IGNORECASE)
GITHUB_WORKSPACE_READ_RE = re.compile(
    r"\$(?:GITHUB_WORKSPACE(?![A-Za-z0-9_])|\{GITHUB_WORKSPACE\})(?!\s*=)"
)
GITHUB_ENV_HELPER = "ci/github-env.sh"
# Positive shape of a key the helper may write: a job-local name that cannot
# collide with any runner, toolchain, loader, or interpreter variable.
GITHUB_ENV_KEY_RE = re.compile(r"CI_JOB_[A-Z0-9_]+\Z")
GITHUB_ENV_HELPER_MENTION_RE = re.compile(r"github[-_]env", re.IGNORECASE)
# The one canonical call: absolute helper path (a step may have `cd`'d), then a
# bare literal key — never a variable, a quoted or concatenated word.
GITHUB_ENV_HELPER_CALL_RE = re.compile(
    r'(?<![^\s;&|(])bash "\$GITHUB_WORKSPACE/\.github/ci/github-env\.sh" '
    r"(?P<key>[A-Z][A-Z0-9_]*) (?=\S)"
)
GITHUB_ENV_KEY_EXACT_REFUSED = frozenset(
    {"PATH", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "IFS", "HOME", "TMPDIR", "PS4"}
)
# Prefixes whose variables steer the runner, a toolchain, a loader, or an
# interpreter of every later step; none is ever a job-local value.
GITHUB_ENV_KEY_REFUSED_PREFIXES = (
    "GITHUB_", "RUNNER_", "ACTIONS_", "INPUT_", "STATE_", "CARGO", "RUST", "LD_",
    "DYLD_", "NODE_", "NPM_", "PYTHON", "PIP_", "PERL", "RUBY", "JAVA_", "GIT_",
    "BASH_", "SSL_", "CURL_", "HTTP", "HTTPS_", "NO_PROXY", "ALL_PROXY",
)
# `pip` runs only as the one canonical hash-checked install (or a read-only
# query). `PIP_CONFIG_FILE=/dev/null` stops pip reading any config file and
# `--isolated` stops it reading `PIP_*` environment variables, so no earlier
# step, `env:` key, or config write can add an index, a requirement, or a
# `no-binary` to it.
PIP_REQUIREMENTS_ARG = "$GITHUB_WORKSPACE/.github/ci/requirements.txt"
CANONICAL_PIP_INSTALL = (
    "PIP_CONFIG_FILE=/dev/null python3 -m pip install --isolated --require-hashes "
    f'--only-binary :all: -r "{PIP_REQUIREMENTS_ARG}"'
)
CANONICAL_PIP_INSTALL_RE = re.compile(
    r"(?<![^\s;&|(])" + re.escape(CANONICAL_PIP_INSTALL) + r"(?![^\s;&|)])"
)
PIP_MENTION_RE = re.compile(r"(?:(?<![A-Za-z0-9_])|(?<=-m))pip[0-9.]*(?![A-Za-z0-9_-])", re.IGNORECASE)
PIP_TOKEN_RE = re.compile(r"(?:.*[/\\])?(?:-m)?pip[0-9.]*(?:\.exe)?", re.IGNORECASE)
PIP_READ_ONLY_COMMANDS = frozenset({"--version", "-V", "list", "show", "freeze", "check", "help", "--help", "-h"})
# pip's environment and config-file inputs: any `PIP_*` name (text or key) and
# any pip config file are refused outside the canonical install's own prefix.
PIP_ENV_NAME_RE = re.compile(r"(?<![A-Za-z0-9_])PIP_[A-Za-z0-9_]*", re.IGNORECASE)
PIP_CONFIG_FILE_RE = re.compile(r"pip\.(?:conf|ini)", re.IGNORECASE)
# Installers outside pip's hash checking.
UNHASHED_INSTALLER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:pipx|easy_install|uvx)(?![A-Za-z0-9_-])"
    r"|(?<![A-Za-z0-9_-])uv\s+(?:pip|tool)(?![A-Za-z0-9_-])"
    r"|setup\.py\s+(?:install|develop)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
# `.github/ci/**` holds the verifier, its helper, and the hashed requirements:
# a `run:` may execute or read it, never write it. A word naming it is
# accepted only as the command itself or as an argument to a read/execute
# command; a redirect into it, or any other command naming it, is refused.
PROTECTED_TREE = ".github/ci"
PROTECTED_TREE_READERS = frozenset({
    "python3", "python", "bash", "sh", "cat", "ls", "test", "[", "[[", "diff", "cmp",
    "sha256sum", "sha512sum", "head", "tail", "rg", "grep", "jq", "source", ".",
    "wc", "stat", "echo", "printf", "shellcheck", "file",
})
SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
# A shell's own argv, as a closed set: single-letter options (`-euxvc`,
# clustered; each `o` takes a named option), and the startup-file opt-outs.
# Anything else (`-s`, `-i`, `-l`, `--rcfile`, ...) changes where its
# commands come from and is refused.
SHELL_LETTER_FLAG_RE = re.compile(r"[-+][euxvco]+")
SHELL_O_OPTIONS = frozenset({"pipefail", "errexit", "nounset", "xtrace"})
SHELL_LONG_FLAGS = frozenset({"--noprofile", "--norc"})
# The one sanctioned pipe into a shell: `cat <file> | sh`, a literal file
# outside the protected tree (the documented `curl ... | sh` delivery).
PIPE_TO_SHELL_SOURCE = "cat"
SHELL_ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# The step `shell:` (and `defaults.run.shell`) a check can read, as a closed
# set of names: a template (`bash -c '...{0}'`), another interpreter
# (`python {0}`), or `sh` is refused, since the text a step's `run:` becomes
# is then no longer the text these checks lex.
STEP_SHELLS = frozenset({"bash", "pwsh", "powershell"})


@dataclass(frozen=True)
class WrapperSpec:
    """How a command wrapper's argv reaches the command it runs: flags taking
    no argument, flags taking the next word (or `--flag=value`), a count of
    leading operands (`timeout`'s DURATION), whether `NAME=value` words are
    assignments, and whether `-<digits>` is a flag. A flag outside these is
    refused — the wrapped command cannot then be established."""

    bare: frozenset[str] = frozenset()
    valued: frozenset[str] = frozenset()
    operands: int = 0
    assignments: bool = False
    numeric_flag: bool = False


COMMAND_WRAPPERS: dict[str, WrapperSpec] = {
    "env": WrapperSpec(
        bare=frozenset({"-i", "-0", "--ignore-environment", "--null", "-"}),
        valued=frozenset({"-u", "--unset", "-C", "--chdir"}),
        assignments=True,
    ),
    "exec": WrapperSpec(bare=frozenset({"-c", "-l"}), valued=frozenset({"-a"})),
    "sudo": WrapperSpec(
        bare=frozenset({"-E", "-n", "-H", "--preserve-env", "--non-interactive"}),
        valued=frozenset({"-u", "-g", "--user", "--group"}),
    ),
    "nice": WrapperSpec(valued=frozenset({"-n", "--adjustment"}), numeric_flag=True),
    "timeout": WrapperSpec(
        bare=frozenset({"--preserve-status", "--foreground", "-v", "--verbose"}),
        valued=frozenset({"-s", "--signal", "-k", "--kill-after"}),
        operands=1,
    ),
    "command": WrapperSpec(bare=frozenset({"-p", "-v", "-V"})),
    "builtin": WrapperSpec(),
    "nohup": WrapperSpec(),
    "time": WrapperSpec(bare=frozenset({"-p"})),
    "xargs": WrapperSpec(
        bare=frozenset({"-0", "-r", "-t", "-x", "--null", "--no-run-if-empty", "--verbose"}),
        valued=frozenset({
            "-n", "-I", "-P", "-d", "-L", "-s", "-E", "-a", "--max-args", "--max-procs",
            "--delimiter", "--arg-file",
        }),
    ),
}
# `xargs` hands its command arguments no check ever sees, so it may run only
# a command that cannot write whatever those arguments name.
XARGS_READERS = frozenset({
    "cat", "ls", "test", "diff", "cmp", "sha256sum", "sha512sum", "head", "tail",
    "wc", "stat", "echo", "printf", "file",
})
# Brace expansion is expanded before a word is judged; a word expanding to
# more alternatives than this is taken to name the protected tree.
BRACE_ALTERNATIVES_LIMIT = 256
# A shell function or alias can shadow any command a check matched by name
# (`bash() { ...; }` before the helper call), so neither is written in a `run:`.
SHELL_SHADOWING_RE = re.compile(
    r"(?<![\w$.:-])[A-Za-z_][\w.:-]*[ \t]*\([ \t]*\)[ \t]*(?:[{(]|\n|\Z)"
    r"|(?<![\w-])function[ \t]+[A-Za-z_]"
    r"|(?<![\w-])(?:alias|unalias)(?![\w-])"
    r"|expand_aliases",
)
# Legacy workflow commands the runner reads from the output the shell prints,
# so matched after quote removal too (`::set-""env`).
LEGACY_COMMAND_RE = re.compile(r"::\s*(?:set-env|add-path|save-state|set-output)", re.IGNORECASE)
# Bound on YAML nesting walked for string scalars; deeper is refused.
STRING_SCALAR_DEPTH_LIMIT = 64

# Bound on local-action nesting (a composite whose steps use another local
# action); a chain deeper than this is refused, never assumed closed.
LOCAL_ACTION_DEPTH_LIMIT = 4


VALID_DISPOSITIONS = {"gate", "gate-external", "nightly-gate", "informational", "delete"}
# Workflows whose jobs are release/automation plumbing, never PR/promotion
# status gates — excluded from the "produced context" set so the drift gate does
# not demand a disposition for a release upload job.
PLUMBING_WORKFLOWS = {
    "release.yml",
    "release-please.yml",
    "rerun-failed-once.yml",
    "nightly-full-gate.yml",
    "ci-health.yml",
}


def expand_matrix_names(name: str, strategy: dict) -> list[str]:
    """Expand a job `name:` containing ${{ matrix.KEY }} over its matrix values.

    Only the simple `matrix: {KEY: [a, b, ...]}` form is expanded (that covers
    every matrix in this repo).  A name with no matrix ref returns [name]; an
    unexpandable ref falls back to a regex-friendly wildcard match later.
    """
    refs = re.findall(r"\$\{\{\s*matrix\.([a-zA-Z0-9_]+)\s*\}\}", name)
    if not refs:
        return [name]
    matrix = (strategy or {}).get("matrix") or {}
    result = [name]
    for key in refs:
        values = matrix.get(key)
        if not isinstance(values, list):
            return [name]  # cannot expand; keep the templated form
        expanded = []
        for base in result:
            for v in values:
                expanded.append(base.replace("${{ matrix.%s }}" % key, str(v)))
                expanded.append(
                    base.replace("${{ matrix.%s }}" % key.strip(), str(v))
                )
        # de-dup while preserving order
        seen = set()
        result = [x for x in expanded if not (x in seen or seen.add(x))]
    return result


class Job:
    """One workflow job: its status contexts and direct `needs`."""

    def __init__(self, workflow: str, job_id: str, contexts: list[str], needs: list[str]):
        self.workflow = workflow
        self.job_id = job_id
        self.contexts = contexts
        self.needs = needs


def produced_contexts(jobs: list[Job]) -> dict[str, list[str]]:
    """Map produced status-context string -> producing workflow filenames."""
    contexts: dict[str, list[str]] = {}
    for job in jobs:
        for ctx in job.contexts:
            contexts.setdefault(ctx, []).append(job.workflow)
    return contexts


def load_deterministic_checks(
    errors: list[str], root: str = REPO_ROOT
) -> list[tuple[str, str]] | None:
    """Parse `ci/deterministic-checks.json` into (context, step) pairs, or
    record why it is malformed.  Strict: the shell consumers match these
    strings byte-exactly, so anything a consumer could misread is rejected.
    """
    where = os.path.join(root, "ci", "deterministic-checks.json")
    try:
        with open(where) as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        errors.append(f"cannot read {where}: {e}")
        return None
    if not isinstance(doc, dict) or not {"about", "checks"} <= set(doc) <= {"about", "checks", TEST_WATCHERS_KEY}:
        errors.append(
            f"{where}: top level must be an object with the keys 'about' and 'checks' "
            f"and at most {TEST_WATCHERS_KEY!r}"
        )
        return None
    checks = doc["checks"]
    if not isinstance(checks, list) or not checks:
        errors.append(f"{where}: 'checks' must be a non-empty list")
        return None
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for i, entry in enumerate(checks):
        if not isinstance(entry, dict) or set(entry) != {"context", "step"}:
            errors.append(f"{where}: checks[{i}] must be an object with exactly the keys 'context' and 'step'")
            continue
        ctx, step = entry["context"], entry["step"]
        bad = False
        for key, val in (("context", ctx), ("step", step)):
            if not isinstance(val, str) or not val or val != val.strip() or "\n" in val:
                errors.append(
                    f"{where}: checks[{i}].{key} = {val!r} must be a non-empty "
                    "single-line string with no leading/trailing whitespace"
                )
                bad = True
        if bad:
            continue
        if ctx in seen:
            errors.append(f"{where}: context {ctx!r} is listed more than once")
            continue
        seen.add(ctx)
        pairs.append((ctx, step))
    return pairs


def check_deterministic_set(wfs: WorkflowSet, errors: list[str]) -> None:
    """`ci/deterministic-checks.json` is the one SSOT behind ci.yml's
    `cancel-on-cheap-red` watcher. Its job set must equal the watcher's `needs:`, and each pair's step must
    be a literal `name:` of that job's steps — a renamed or unnamed check step
    would otherwise never match and silently disable the watcher.

    It reads the watcher workflow's typed jobs (`WorkflowSet`) for the
    watcher's `needs:`, contexts, steps and masking keys — not the
    `ToolJob`/`ClosedStep` structures `check_workflow_steps` parses for
    checks 6-7, since a deterministic check is not itself required to be a
    tool job.
    """
    pairs = load_deterministic_checks(errors, wfs.root)
    if pairs is None:
        return

    wf = wfs.get(CANCEL_WATCHER_WORKFLOW)
    by_job_id = {j.job_id: j for j in wf.jobs} if wf is not None else {}
    watcher = by_job_id.get(CANCEL_WATCHER_JOB_ID)
    if watcher is None:
        errors.append(
            f"{CANCEL_WATCHER_WORKFLOW} has no {CANCEL_WATCHER_JOB_ID!r} job — "
            f"{DETERMINISTIC_CHECKS_FILE} has no watcher to check against"
        )
        return

    # context -> job id, over single-context (non-matrix) jobs of ci.yml only:
    # a matrix leg's context cannot be tied to one check step unambiguously.
    ctx_to_job: dict[str, str] = {}
    for j in by_job_id.values():
        if len(j.contexts) == 1:
            ctx_to_job[j.contexts[0]] = j.job_id

    listed_ids: set[str] = set()
    for ctx, step in pairs:
        job_id = ctx_to_job.get(ctx)
        if job_id is None:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: context {ctx!r} is not the "
                f"context of a single-context job in {CANCEL_WATCHER_WORKFLOW}"
            )
            continue
        listed_ids.add(job_id)
        raw_job = by_job_id[job_id].raw
        if "strategy" in raw_job:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: job {job_id!r} has a `strategy:`; "
                "a deterministic check must be a single unexpanded job"
            )
        if "${{" in ctx or "${{" in step:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: {ctx!r}/{step!r} contains an "
                "expression; consumers match literal names only"
            )
        steps = raw_job.get("steps") or []
        named = [st for st in steps if isinstance(st, dict) and st.get("name") == step]
        if len(named) != 1:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: job {job_id!r} must have exactly "
                f"one step named {step!r} (found {len(named)})"
            )
            continue
        if MASKING_KEYS.intersection(named[0]):
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: step {step!r} of job {job_id!r} "
                "must run unconditionally: no `if:` and no `continue-on-error:`"
            )
        # A job-level `if:` is admitted: a path-filtered skip never fires the
        # cancel, the conservative outcome for the watcher. A failure-ignored
        # job would hand the watcher a red step under a green job.
        if "continue-on-error" in raw_job:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: job {job_id!r} has a job-level "
                "`continue-on-error:`; a deterministic check's failure must fail its job"
            )

    needed = set(watcher.needs)
    unknown = needed - set(by_job_id)
    if unknown:
        errors.append(
            f"{CANCEL_WATCHER_WORKFLOW}: {CANCEL_WATCHER_JOB_ID!r} needs "
            f"unknown job(s) {sorted(unknown)}"
        )
    missing = listed_ids - needed
    extra = needed - listed_ids - unknown
    if missing:
        errors.append(
            f"{DETERMINISTIC_CHECKS_FILE} lists job(s) {sorted(missing)} but "
            f"{CANCEL_WATCHER_JOB_ID!r} does not `needs:` them"
        )
    if extra:
        errors.append(
            f"{CANCEL_WATCHER_JOB_ID!r} needs {sorted(extra)} but they are "
            f"missing from {DETERMINISTIC_CHECKS_FILE}"
        )


def load_test_watchers(errors: list[str], root: str = REPO_ROOT) -> list[str] | None:
    """`deterministic-checks.json`'s `test_watchers`: the ci.yml job ids each
    owning one merge-group test watcher, or None (with the reason recorded)
    when the file or the list is malformed. An absent key is no watchers: no
    run is ever cancelled, the conservative outcome."""
    if load_deterministic_checks(errors, root) is None:
        return None
    where = os.path.join(root, "ci", "deterministic-checks.json")
    with open(where) as f:
        doc = json.load(f)
    if TEST_WATCHERS_KEY not in doc:
        return []
    ids = doc[TEST_WATCHERS_KEY]
    if not isinstance(ids, list) or not ids:
        errors.append(f"{where}: {TEST_WATCHERS_KEY!r} must be a non-empty list of ci.yml job ids")
        return None
    out: list[str] = []
    for i, jid in enumerate(ids):
        if not isinstance(jid, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", jid):
            errors.append(f"{where}: {TEST_WATCHERS_KEY}[{i}] = {jid!r} is not a job id")
            return None
        if jid in out:
            errors.append(f"{where}: {TEST_WATCHERS_KEY} lists {jid!r} more than once")
            return None
        out.append(jid)
    return out


def test_watcher_grants(producers: list[str]) -> dict[tuple[str, str | None, str], str]:
    """The `WRITE_GRANTS` rows the generated test watchers hold."""
    return {
        (TEST_WATCHER_WORKFLOW, TEST_WATCHER_PREFIX + p, "actions"): (
            f"cancels a merge-group run once a {p!r} test red is proven"
        )
        for p in producers
    }


def is_test_watcher(fname: str, wj: WorkflowJob) -> bool:
    """Whether a job carries the test-watcher id and the exact merge-group-only
    `if:`. Checks 8 and 11 admit exactly this shape; `check_test_watchers`
    holds every such job to the generated set and its whole pinned shape."""
    return (
        fname == TEST_WATCHER_WORKFLOW
        and wj.job_id.startswith(TEST_WATCHER_PREFIX)
        and wj.raw.get("if") == TEST_WATCHER_IF
    )


def expected_test_watcher_steps(producer_context: str) -> list[dict]:
    """The proof and cancel steps of a test watcher, as YAML loads them; the
    leading pinned checkout is compared apart (its pin moves)."""
    return [
        {
            "name": "Prove a test red",
            "id": TEST_WATCHER_PROOF_ID,
            "env": {
                "GH_TOKEN": "${{ github.token }}",
                "REPO": "${{ github.repository }}",
                "RUN_ID": "${{ github.run_id }}",
                "RUN_ATTEMPT": "${{ github.run_attempt }}",
                "PRODUCER": producer_context,
            },
            "run": "python3 .github/ci/rerun_policy.py --proven-test-red",
        },
        {
            "name": "Cancel the run on a proven test red",
            "if": TEST_WATCHER_CANCEL_IF,
            "env": {
                "GH_TOKEN": "${{ github.token }}",
                "REPO": "${{ github.repository }}",
                "RUN_ID": "${{ github.run_id }}",
            },
            "run": (
                'gh run cancel "$RUN_ID" --repo "$REPO" || '
                'echo "::warning::gh run cancel failed for run $RUN_ID."'
            ),
        },
    ]


def check_test_watchers(wfs: WorkflowSet, errors: list[str]) -> None:
    """The merge-group test watchers are exactly the jobs generated from
    `test_watchers`: one per listed producer, none other, each in its pinned
    shape — `needs: [changes, <producer>]`, `if:` exactly `TEST_WATCHER_IF`,
    `actions: write` + `contents: read` only, a sparse checkout of the
    classifier, the proof step, and a cancel step gated on the proof's exact
    `true`. Each producer is a tests-phase ci.yml job whose failed legs the
    classifier's leg rule picks out exactly, and `changes` publishes the
    merge-group marker the watchers read."""
    where = f"{DETERMINISTIC_CHECKS_FILE} {TEST_WATCHERS_KEY}"
    producers = load_test_watchers(errors, wfs.root)
    if producers is None:
        return
    wf = wfs.get(TEST_WATCHER_WORKFLOW)
    for other in wfs.workflows:
        if other.fname == TEST_WATCHER_WORKFLOW:
            continue
        for wj in other.jobs:
            if wj.job_id.startswith(TEST_WATCHER_PREFIX):
                errors.append(
                    f"{other.fname}: job {wj.job_id!r} is named as a test watcher; "
                    f"test watchers live only in {TEST_WATCHER_WORKFLOW}"
                )
    if wf is None:
        if producers:
            errors.append(f"{where}: {TEST_WATCHER_WORKFLOW} is absent")
        return
    by_id = {j.job_id: j for j in wf.jobs}
    expected = {TEST_WATCHER_PREFIX + p: p for p in producers}
    for jid in sorted(set(by_id) - set(expected)):
        if jid.startswith(TEST_WATCHER_PREFIX):
            errors.append(
                f"{TEST_WATCHER_WORKFLOW}: job {jid!r} is not a generated test watcher — "
                f"its producer is not listed in {where}; refused"
            )
    if producers:
        changes = by_id.get("changes")
        outputs = changes.raw.get("outputs") if changes is not None else None
        got = outputs.get(MERGE_GROUP_OUTPUT) if isinstance(outputs, dict) else None
        if got != MERGE_GROUP_OUTPUT_VALUE:
            errors.append(
                f"{TEST_WATCHER_WORKFLOW}: `changes` output {MERGE_GROUP_OUTPUT!r} must be exactly "
                f"{MERGE_GROUP_OUTPUT_VALUE!r} (the test watchers' marker), got {got!r}"
            )
    contexts = [c for j in wf.jobs for c in j.contexts]
    for watcher_id, producer_id in expected.items():
        loc = f"{TEST_WATCHER_WORKFLOW}: test watcher {watcher_id!r}"
        producer = by_id.get(producer_id)
        if producer is None or producer_id.startswith(TEST_WATCHER_PREFIX):
            errors.append(f"{where}: {producer_id!r} is not a ci.yml producer job")
            continue
        conjuncts = _top_level_conjuncts(str(producer.raw.get("if", "")))
        if conjuncts is None or TEST_WATCHER_PRODUCER_MARKER not in conjuncts:
            errors.append(
                f"{where}: {producer_id!r} is not a tests-phase job (its `if:` lacks "
                f"{TEST_WATCHER_PRODUCER_MARKER!r} at the top level)"
            )
        base = str(producer.raw.get("name", producer_id))
        if "${{" in base or base != base.strip() or not base.isprintable():
            errors.append(f"{where}: {producer_id!r} has a templated or unprintable context base {base!r}")
            continue
        legs = {c for c in contexts if rerun_policy.is_leg_of(c, base)}
        if legs != set(producer.contexts):
            errors.append(
                f"{where}: the leg rule over {base!r} picks {sorted(legs)}, not exactly "
                f"{producer_id!r}'s own contexts {sorted(producer.contexts)} — another job's red "
                "could cancel the run"
            )
        wj = by_id.get(watcher_id)
        if wj is None:
            errors.append(f"{loc} is missing; {where} lists {producer_id!r}")
            continue
        job = wj.raw
        keys = set(job)
        if keys != {"runs-on", "needs", "if", "permissions", "steps"}:
            errors.append(f"{loc} carries keys {sorted(keys)}; exactly runs-on, needs, if, permissions, steps")
        if job.get("runs-on") != "ubuntu-latest":
            errors.append(f"{loc} `runs-on:` must be `ubuntu-latest`")
        if job.get("needs") != ["changes", producer_id]:
            errors.append(f"{loc} `needs:` must be exactly [changes, {producer_id}], got {job.get('needs')!r}")
        if job.get("if") != TEST_WATCHER_IF:
            errors.append(
                f"{loc} `if:` must be exactly {TEST_WATCHER_IF!r} — `failure()` and the "
                f"merge-group marker, nothing else; got {job.get('if')!r}"
            )
        if job.get("permissions") != TEST_WATCHER_PERMISSIONS:
            errors.append(
                f"{loc} `permissions:` must be exactly {TEST_WATCHER_PERMISSIONS!r}, "
                f"got {job.get('permissions')!r}"
            )
        steps = job.get("steps")
        if not isinstance(steps, list) or len(steps) != 3 or not all(isinstance(s, dict) for s in steps):
            errors.append(f"{loc} must have exactly three steps: the checkout, the proof, the cancel")
            continue
        checkout = steps[0]
        if (
            set(checkout) != {"uses", "with"}
            or not isinstance(checkout.get("uses"), str)
            or not _CHECKOUT_PIN.fullmatch(checkout["uses"])
            or checkout.get("with") != TEST_WATCHER_CHECKOUT_WITH
        ):
            errors.append(f"{loc} step 1 must be the pinned sparse checkout of `.github/ci/rerun_policy.py`")
        proof, cancel = expected_test_watcher_steps(base)
        if steps[1] != proof:
            errors.append(f"{loc} step 2 must be exactly the proof step {proof!r}, got {steps[1]!r}")
        if steps[2] != cancel:
            errors.append(
                f"{loc} step 3 must be exactly the cancel step gated on {TEST_WATCHER_CANCEL_IF!r} "
                f"(no cancel on an unproven red), got {steps[2]!r}"
            )


def _refuse_shape(loc: str, what: str, expected: str, got: object, errors: list[str]) -> None:
    errors.append(
        f"{loc}: {what} is not {expected} (got {type(got).__name__}: {got!r}) — "
        "cannot be audited; refused fail-closed"
    )


@dataclass(frozen=True)
class Step:
    """One workflow (or composite action) step, typed just enough for the
    step checks: `uses:`/`name:`/`run:`/`shell:` are read nowhere
    else in this module via raw `.get()`.
    """

    raw: dict

    def _str(self, key: str) -> str | None:
        v = self.raw.get(key)
        return v if isinstance(v, str) else None

    @property
    def name(self) -> str | None:
        return self._str("name")

    @property
    def uses(self) -> str | None:
        return self._str("uses")

    @property
    def run(self) -> str | None:
        return self._str("run")

    @property
    def shell(self) -> str | None:
        return self._str("shell")

    @property
    def label(self) -> str:
        return self.name or self.uses or "<unnamed>"


def _typed_steps(container: dict, loc: str, errors: list[str]) -> list[Step]:
    """`steps:` of a job or composite `runs:` as typed steps. Absent is empty;
    present but not a list, or an entry that is not a mapping, is refused —
    an unreadable step cannot be audited."""
    if "steps" not in container:
        return []
    raw = container["steps"]
    if not isinstance(raw, list):
        _refuse_shape(loc, "steps:", "a list", raw, errors)
        return []
    out: list[Step] = []
    for i, st in enumerate(raw):
        if isinstance(st, dict):
            out.append(Step(st))
        else:
            _refuse_shape(loc, f"steps[{i}]", "a mapping", st, errors)
    return out


JobId = NewType("JobId", str)
ContextName = NewType("ContextName", str)
JobNeeds = tuple[JobId, ...]


class ErrorKind(enum.Enum):
    """Every typed refusal: the shapes the one workflow load
    (`WorkflowSet.load`) refuses, and the manifest-reference and
    context-name rules checked against that load."""

    UNREADABLE = "unreadable"
    YAML_INVALID = "yaml-invalid"
    DOCUMENT_NOT_MAPPING = "document-not-mapping"
    JOBS_NOT_MAPPING = "jobs-not-mapping"
    JOB_NOT_MAPPING = "job-not-mapping"
    NEEDS_EMPTY_STRING = "needs-empty-string"
    NEEDS_EMPTY_LIST = "needs-empty-list"
    NEEDS_NULL = "needs-null"
    NEEDS_BOOL = "needs-bool"
    NEEDS_NUMBER = "needs-number"
    NEEDS_NOT_LIST = "needs-not-list"
    NEEDS_MEMBER_NOT_STRING = "needs-member-not-string"
    NEEDS_MEMBER_EMPTY = "needs-member-empty"
    NEEDS_DUPLICATE = "needs-duplicate"
    NEEDS_UNKNOWN = "needs-unknown"
    PERMISSIONS_MALFORMED = "permissions-malformed"
    PERMISSIONS_MISSING = "permissions-missing"
    ENTRY_MALFORMED = "entry-malformed"
    PRODUCER_UNKNOWN = "producer-unknown"
    PRODUCER_MISMATCH = "producer-mismatch"
    CONTEXT_NOT_PRODUCED = "context-not-produced"
    DELETE_STILL_PRODUCED = "delete-still-produced"
    AGGREGATE_IS_CONTEXT = "aggregate-is-context"
    AGGREGATE_UNKNOWN_JOB = "aggregate-unknown-job"
    AGGREGATOR_NOT_ONE_JOB = "aggregator-not-one-job"
    AGGREGATES_NEEDS_MISMATCH = "aggregates-needs-mismatch"
    AGGREGATOR_NOT_ALWAYS = "aggregator-not-always"
    CONTEXT_DUPLICATE = "context-duplicate"
    CONTEXT_STEM_SHARED = "context-stem-shared"
    ENV_CONTEXT_UNAVAILABLE = "env-context-unavailable"
    JOB_GUARD_UNADMITTED = "job-guard-unadmitted"
    STEP_GUARD_UNADMITTED = "step-guard-unadmitted"
    CLASSIFIER_UNPAIRED = "classifier-unpaired"
    NO_DECIDER = "no-decider"
    DECIDER_ROW_STALE = "decider-row-stale"
    KNOWN_SKIP_ROW_STALE = "known-skip-row-stale"
    JOB_MASKED = "job-masked"
    DECIDER_ROW_AMBIGUOUS = "decider-row-ambiguous"
    INLINE_DECIDER_UNADMITTED = "inline-decider-unadmitted"
    SCRIPT_ACTION_ROW_INVALID = "script-action-row-invalid"
    MIRRORED_STEP_UNADMITTED = "mirrored-step-unadmitted"
    MIRRORED_ENV_ROW_STALE = "mirrored-env-row-stale"
    TOOL_UNLISTED = "tool-unlisted"
    TOOL_ARGV_UNLISTED = "tool-argv-unlisted"
    MAINTAINER_TOOL_IN_WORKFLOW = "maintainer-tool-in-workflow"
    TOOL_ROW_STALE = "tool-row-stale"
    PERMISSIONS_FORGING = "permissions-forging"
    WRITE_GRANT_UNLISTED = "write-grant-unlisted"
    WRITE_GRANT_ROW_STALE = "write-grant-row-stale"
    ACTION_METADATA_MISSING = "action-metadata-missing"
    ACTION_METADATA_UNPROVEN = "action-metadata-unproven"
    ACTION_METADATA_STALE = "action-metadata-stale"
    ACTION_METADATA_MALFORMED = "action-metadata-malformed"
    ACTION_INPUT_UNDECLARED = "action-input-undeclared"
    ACTION_INPUT_CASE_VARIANT = "action-input-case-variant"
    ACTION_INPUT_REQUIRED_MISSING = "action-input-required-missing"
    ACTION_INPUT_DEPRECATED = "action-input-deprecated"
    CACHE_WRITER_UNMODELLED = "cache-writer-unmodelled"
    CACHE_WRITER_ROW_INVALID = "cache-writer-row-invalid"


@dataclass(frozen=True)
class ManifestError:
    """A typed refusal: what (`kind`), where (`file`, `path` inside it), why."""

    kind: ErrorKind
    file: str
    path: str
    detail: str

    def render(self) -> str:
        loc = f"{self.file}: {self.path}" if self.path else self.file
        return f"{loc}: {self.detail} [{self.kind.name}]"


def _parse_needs(raw: object, jid: str, ids: frozenset[str], fname: str) -> JobNeeds | ManifestError:
    """A job's `needs:` value (present key) as `JobNeeds`: a non-empty string,
    or a non-empty list of non-empty, unique strings, each a job of the same
    workflow. Every other shape is its own refusal — none means "no needs"."""
    path = f"job {jid!r} needs:"

    def refuse(kind: ErrorKind, detail: str) -> ManifestError:
        return ManifestError(kind, fname, path, f"{detail} (got {raw!r}); refused")

    if isinstance(raw, bool):
        return refuse(ErrorKind.NEEDS_BOOL, "is a boolean, not a job id or list of job ids")
    if raw is None:
        return refuse(ErrorKind.NEEDS_NULL, "is null; omit the key for a job with no needs")
    if isinstance(raw, (int, float)):
        return refuse(ErrorKind.NEEDS_NUMBER, "is a number, not a job id or list of job ids")
    if isinstance(raw, str):
        members: list[object] = [raw]
        if not raw:
            return refuse(ErrorKind.NEEDS_EMPTY_STRING, "is the empty string")
    elif isinstance(raw, list):
        if not raw:
            return refuse(ErrorKind.NEEDS_EMPTY_LIST, "is the empty list; omit the key for a job with no needs")
        members = list(raw)
    else:
        return refuse(ErrorKind.NEEDS_NOT_LIST, "is not a job id or list of job ids")
    out: list[JobId] = []
    for m in members:
        if not isinstance(m, str):
            return refuse(ErrorKind.NEEDS_MEMBER_NOT_STRING, f"member {m!r} is not a string")
        if not m:
            return refuse(ErrorKind.NEEDS_MEMBER_EMPTY, "holds the empty string")
        if m in out:
            return refuse(ErrorKind.NEEDS_DUPLICATE, f"names {m!r} twice")
        if m not in ids:
            return refuse(ErrorKind.NEEDS_UNKNOWN, f"names {m!r}, which is not a job of {fname}")
        out.append(JobId(m))
    return tuple(out)


class Access(enum.Enum):
    READ = "read"
    WRITE = "write"
    NONE = "none"


# Every `permissions:` scope GitHub defines for a `GITHUB_TOKEN`.
PERMISSION_SCOPES = frozenset({
    "actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token",
    "issues", "models", "packages", "pages", "pull-requests", "repository-projects",
    "security-events", "statuses",
})


@dataclass(frozen=True)
class Permissions:
    """A `permissions:` value: `read-all`/`write-all` (`every` set), or a
    mapping from a scope of `PERMISSION_SCOPES` to an `Access` (`{}` is the
    empty mapping: no scope at all)."""

    every: Access | None
    scopes: tuple[tuple[str, Access], ...]

    @staticmethod
    def parse(raw: object) -> Permissions | str:
        """The typed value, or why `raw` is no `permissions:` value."""
        if isinstance(raw, str):
            word = {"read-all": Access.READ, "write-all": Access.WRITE}.get(raw)
            return Permissions(word, ()) if word else f"{raw!r} is neither read-all nor write-all"
        if not isinstance(raw, dict):
            return f"{raw!r} is not read-all, write-all, or a scope mapping"
        scopes: list[tuple[str, Access]] = []
        for k, v in raw.items():
            if not isinstance(k, str) or k not in PERMISSION_SCOPES:
                return f"scope {k!r} is not one of {sorted(PERMISSION_SCOPES)}"
            access = next((a for a in Access if a.value == v), None) if isinstance(v, str) else None
            if access is None:
                return f"scope {k!r} has access {v!r}, not read, write, or none"
            scopes.append((k, access))
        return Permissions(None, tuple(scopes))

    def write_scopes(self) -> frozenset[str]:
        """Every scope this value grants `write` (all of them for `write-all`)."""
        if self.every is Access.WRITE:
            return PERMISSION_SCOPES
        return frozenset(k for k, a in self.scopes if a is Access.WRITE)


def _grants_write(raw: object) -> bool:
    """True when a raw `permissions:` value grants a write scope, or is no
    `permissions:` value at all (fail closed)."""
    perms = Permissions.parse(raw)
    return isinstance(perms, str) or bool(perms.write_scopes())


@dataclass(frozen=True)
class WorkflowJob:
    """One job, typed: its id, raw mapping, `needs:` (parsed by
    `_parse_needs`; a refused value reads as no needs, its refusal on record),
    and its own `permissions:` (None when absent or refused)."""

    job_id: JobId
    raw: dict
    needs: JobNeeds
    permissions: Permissions | None

    @property
    def contexts(self) -> list[str]:
        """The status contexts this job reports, matrix legs expanded."""
        strategy = self.raw.get("strategy")
        return expand_matrix_names(str(self.raw.get("name", self.job_id)), strategy if isinstance(strategy, dict) else {})


class Workspace(enum.Enum):
    """What a workflow's jobs may find in their workspace.

    `CHECKOUT` — a step may check out the repository, so `.github/ci/**` may
    sit in the workspace for an earlier step to rewrite; check 7's ordering
    rule and write scan guard it. `NONE` — the workflow is head-free
    (`head_free`): no step or job `uses:` anything and nothing runs `git`, so
    no checkout ever populates the workspace and every command is the
    workflow's own `run:` text.
    """

    CHECKOUT = "checkout"
    NONE = "none"


@dataclass(frozen=True)
class Workflow:
    """One workflow file, typed. `text` is its source (several checks scan
    the raw text as defence in depth); `permissions` its top-level value
    (None when absent or refused)."""

    fname: str
    doc: dict
    text: str
    jobs: list[WorkflowJob]
    workspace: Workspace
    permissions: Permissions | None

    @property
    def is_plumbing(self) -> bool:
        """Release/automation plumbing: never a PR or promotion status gate."""
        return self.fname in PLUMBING_WORKFLOWS

    def job(self, job_id: str) -> WorkflowJob | None:
        return next((j for j in self.jobs if j.job_id == job_id), None)


@dataclass(frozen=True)
class WorkflowSet:
    """Every workflow under `root/workflows` (`*.yml` and `*.yaml`), parsed
    once. A file refused whole (invalid YAML, not a mapping) is absent from
    `workflows`; every refusal is in `refusals`, rendered once by `main`."""

    root: str
    workflows: tuple[Workflow, ...]
    refusals: tuple[ManifestError, ...]

    @staticmethod
    def load(root: str) -> WorkflowSet:
        """The one YAML load of a workflow file in this module."""
        out: list[Workflow] = []
        refusals: list[ManifestError] = []
        for path in _workflow_files(root):
            fname = os.path.basename(path)
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError) as e:
                refusals.append(ManifestError(ErrorKind.UNREADABLE, fname, "", f"cannot read: {e}"))
                continue
            try:
                doc = strict_yaml.safe_load(text)
            except yaml.YAMLError as e:
                refusals.append(ManifestError(ErrorKind.YAML_INVALID, fname, "", f"is not valid YAML: {e}"))
                continue
            if not isinstance(doc, dict):
                refusals.append(ManifestError(
                    ErrorKind.DOCUMENT_NOT_MAPPING, fname, "",
                    f"the workflow document is not a mapping (got {type(doc).__name__}: {doc!r}); refused",
                ))
                continue
            raw_jobs = doc.get("jobs")
            if not isinstance(raw_jobs, dict) or not raw_jobs:
                refusals.append(ManifestError(
                    ErrorKind.JOBS_NOT_MAPPING, fname, "",
                    f"jobs: is not a non-empty mapping (got {type(raw_jobs).__name__}: {raw_jobs!r}); refused",
                ))
                raw_jobs = {}
            ids = frozenset(str(j) for j in raw_jobs)
            jobs: list[WorkflowJob] = []
            for jid, j in raw_jobs.items():
                jid = str(jid)
                if not isinstance(j, dict):
                    refusals.append(ManifestError(
                        ErrorKind.JOB_NOT_MAPPING, fname, f"job {jid!r}",
                        f"the job is not a mapping (got {type(j).__name__}: {j!r}); refused",
                    ))
                    continue
                needs: JobNeeds = ()
                if "needs" in j:
                    parsed = _parse_needs(j["needs"], jid, ids, fname)
                    if isinstance(parsed, ManifestError):
                        refusals.append(parsed)
                    else:
                        needs = parsed
                jobs.append(WorkflowJob(JobId(jid), j, needs, _load_permissions(j, fname, f"job {jid!r}", refusals)))
            workspace = Workspace.NONE if head_free(doc, text) else Workspace.CHECKOUT
            out.append(Workflow(fname, doc, text, jobs, workspace, _load_permissions(doc, fname, "", refusals)))
        return WorkflowSet(root, tuple(out), tuple(refusals))

    def get(self, fname: str) -> Workflow | None:
        return next((w for w in self.workflows if w.fname == fname), None)

    def rendered(self) -> list[str]:
        return [r.render() for r in self.refusals]

    def jobs(self) -> list[Job]:
        """Every job of every non-plumbing workflow, as the plain `Job` view
        checks 1, 3 and 5 share."""
        return [
            Job(wf.fname, j.job_id, j.contexts, list(j.needs))
            for wf in self.workflows
            if not wf.is_plumbing
            for j in wf.jobs
        ]


def _load_permissions(container: dict, fname: str, where: str, refusals: list[ManifestError]) -> Permissions | None:
    if "permissions" not in container:
        return None
    perms = Permissions.parse(container["permissions"])
    if isinstance(perms, str):
        path = f"{where} permissions:" if where else "permissions:"
        refusals.append(ManifestError(ErrorKind.PERMISSIONS_MALFORMED, fname, path, f"{perms}; refused"))
        return None
    return perms


# Scopes whose write grant lets a workflow token forge a status context or a
# check run (a required context then reads green with nothing run).
FORGING_SCOPES = frozenset({"statuses", "checks"})
# Every write grant a workflow token holds: (workflow, job id or None for the
# workflow level, scope) -> why it needs it. A grant not listed, or a row no
# workflow grants, is refused.
WRITE_GRANTS: dict[tuple[str, str | None, str], str] = {
    ("release-please.yml", None, "contents"): "release-please pushes the release branch and tag",
    ("release-please.yml", None, "pull-requests"): "release-please opens and updates the release PR",
    ("release.yml", None, "contents"): "uploads the release assets",
    ("docs-pages.yml", None, "pages"): "deploys the docs site",
    ("docs-pages.yml", None, "id-token"): "the Pages deployment authenticates by OIDC",
    ("nightly-full-gate.yml", None, "actions"): "dispatches ci.yml",
    ("rerun-failed-once.yml", None, "actions"): "reads job logs and reruns failed jobs",
    ("ci.yml", "cancel-on-cheap-red", "actions"): "cancels the run once a cheap check is red",
    ("static.yml", "cache-prune", "actions"): "deletes the cache entries no step of the tree can restore",
    ("ci-health.yml", None, "issues"): "opens and updates the CI health issue",
}


def check_permissions(
    wfs: WorkflowSet, errors: list[str], grants: dict[tuple[str, str | None, str], str] | None = None
) -> None:
    """Every workflow declares a top-level `permissions:` (the default token
    may write); no `permissions:` value, workflow or job level, is
    `write-all` or grants a `FORGING_SCOPES` write; and every other write
    grant is a `WRITE_GRANTS` row, every row one some workflow grants."""
    if grants is None:
        # The watcher rows derive from the SSOT; a malformed one yields none,
        # and `check_test_watchers` records why.
        grants = {**WRITE_GRANTS, **test_watcher_grants(load_test_watchers([], wfs.root) or [])}
    seen: set[tuple[str, str | None, str]] = set()
    for wf in wfs.workflows:
        if "permissions" not in wf.doc:
            errors.append(ManifestError(
                ErrorKind.PERMISSIONS_MISSING, wf.fname, "",
                "declares no top-level `permissions:` — the default token may write; refused",
            ).render())
        levels = [(None, wf.permissions, "permissions:")]
        levels += [(wj.job_id, wj.permissions, f"job {wj.job_id!r} permissions:") for wj in wf.jobs]
        for jid, perms, path in levels:
            if perms is None:
                continue
            if perms.every is Access.WRITE:
                errors.append(ManifestError(
                    ErrorKind.PERMISSIONS_FORGING, wf.fname, path,
                    "is `write-all`, which lets the token write commit statuses and check runs; refused",
                ).render())
                continue
            for scope in sorted(perms.write_scopes()):
                if scope in FORGING_SCOPES:
                    errors.append(ManifestError(
                        ErrorKind.PERMISSIONS_FORGING, wf.fname, path,
                        f"grants `{scope}: write`, which lets the token forge a required context; refused",
                    ).render())
                elif (wf.fname, jid, scope) not in grants:
                    errors.append(ManifestError(
                        ErrorKind.WRITE_GRANT_UNLISTED, wf.fname, path,
                        f"grants `{scope}: write`, which `WRITE_GRANTS` does not list; refused",
                    ).render())
                else:
                    seen.add((wf.fname, jid, scope))
    for row in sorted(set(grants) - seen, key=str):
        fname, jid, scope = row
        where = f"job {jid!r} permissions:" if jid is not None else "permissions:"
        errors.append(ManifestError(
            ErrorKind.WRITE_GRANT_ROW_STALE, fname, where,
            f"has a `WRITE_GRANTS` row for `{scope}: write` but grants no such write; remove the row",
        ).render())


@dataclass(frozen=True)
class ManifestEntry:
    """A `ci/check-manifest.yml` entry's references, typed: the context it
    classifies, the workflow it says produces it, and the job ids (never
    context names) whose outcome its verdict reports."""

    context: ContextName
    disposition: str
    producer: str | None
    aggregates: tuple[JobId, ...]
    internal: bool

    @staticmethod
    def parse(raw: object) -> ManifestEntry | ManifestError:
        def refuse(detail: str) -> ManifestError:
            return ManifestError(ErrorKind.ENTRY_MALFORMED, MANIFEST_NAME, f"entry {raw!r}", f"{detail}; refused")

        if not isinstance(raw, dict):
            return refuse("is not a mapping")
        ctx, disp, producer = raw.get("context"), raw.get("disposition"), raw.get("producer")
        if not isinstance(ctx, str) or not ctx:
            return refuse("`context:` is not a non-empty string")
        if not isinstance(disp, str):
            return refuse("`disposition:` is not a string")
        if producer is not None and (not isinstance(producer, str) or not producer):
            return refuse("`producer:` is not a non-empty string")
        aggs = raw.get("aggregates", [])
        if not isinstance(aggs, list) or ("aggregates" in raw and not aggs):
            return refuse("`aggregates:` is not a non-empty list")
        if not all(isinstance(a, str) and a for a in aggs) or len(set(aggs)) != len(aggs):
            return refuse("`aggregates:` holds a non-string, empty or duplicate member")
        internal = raw.get("internal", False)
        if not isinstance(internal, bool):
            return refuse("`internal:` is not a boolean")
        return ManifestEntry(ContextName(ctx), disp, producer, tuple(JobId(a) for a in aggs), internal)


MANIFEST_NAME = "ci/check-manifest.yml"
# The phase classifier job a verdict needs without reporting it.
CLASSIFIER_JOB = "changes"


def _producing_jobs(wfs: WorkflowSet) -> dict[str, list[tuple[Workflow, WorkflowJob]]]:
    """Every produced context -> its producing (workflow, job) pairs, over
    every workflow, plumbing included."""
    out: dict[str, list[tuple[Workflow, WorkflowJob]]] = {}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            for ctx in wj.contexts:
                out.setdefault(ctx, []).append((wf, wj))
    return out


def check_manifest_references(wfs: WorkflowSet, entries: list, errors: list[str]) -> list[ManifestEntry]:
    """Every manifest reference names what the workflows really hold: the
    producer is the workflow that produces the context; a classified context
    is produced (unless `internal`), a `delete` one is not; `aggregates:`
    names job ids of the producer, exactly the aggregator's `needs:` minus
    the classifier, under an `if: always()` aggregator. Returns the typed
    entries."""
    producing = _producing_jobs(wfs)
    typed: list[ManifestEntry] = []

    def refuse(kind: ErrorKind, ctx: str, detail: str) -> None:
        errors.append(ManifestError(kind, MANIFEST_NAME, f"context {ctx!r}", detail).render())

    for raw in entries:
        entry = ManifestEntry.parse(raw)
        if isinstance(entry, ManifestError):
            errors.append(entry.render())
            continue
        typed.append(entry)
        ctx = entry.context
        hits = producing.get(ctx, [])
        if entry.disposition == "delete":
            if hits:
                refuse(
                    ErrorKind.DELETE_STILL_PRODUCED, ctx,
                    f"is `delete` but {', '.join(sorted({wf.fname for wf, _ in hits}))} still produces it; refused",
                )
            continue
        if entry.disposition == "gate-external" or entry.producer is None:
            continue
        wf = wfs.get(entry.producer)
        if wf is None:
            refuse(ErrorKind.PRODUCER_UNKNOWN, ctx, f"names producer {entry.producer!r}, which is not a loaded workflow; refused")
            continue
        others = sorted({w.fname for w, _ in hits} - {wf.fname})
        if others:
            refuse(
                ErrorKind.PRODUCER_MISMATCH, ctx,
                f"names producer {wf.fname!r} but {', '.join(others)} produces it; refused",
            )
            continue
        own = [wj for w, wj in hits if w is wf]
        if not own and not entry.internal:
            refuse(ErrorKind.CONTEXT_NOT_PRODUCED, ctx, f"is produced by no job of its producer {wf.fname!r}; refused")
            continue
        if not entry.aggregates:
            continue
        ids = {wj.job_id for wj in wf.jobs}
        names = {c for wj in wf.jobs for c in wj.contexts}
        for a in entry.aggregates:
            if a in ids:
                continue
            if a in names or any(c.startswith(f"{a} (") for c in names):
                refuse(ErrorKind.AGGREGATE_IS_CONTEXT, ctx, f"aggregates {a!r}, a context name; name the job id; refused")
            else:
                refuse(ErrorKind.AGGREGATE_UNKNOWN_JOB, ctx, f"aggregates {a!r}, which is not a job of {wf.fname}; refused")
        if len(own) != 1:
            refuse(
                ErrorKind.AGGREGATOR_NOT_ONE_JOB, ctx,
                f"aggregates jobs but is produced by {len(own)} jobs of {wf.fname}, not one aggregator; refused",
            )
            continue
        agg_job = own[0]
        needed = set(agg_job.needs) - {CLASSIFIER_JOB}
        listed = set(entry.aggregates)
        if listed != needed:
            refuse(
                ErrorKind.AGGREGATES_NEEDS_MISMATCH, ctx,
                f"`aggregates:` {sorted(listed)} must equal job {agg_job.job_id!r}'s `needs:` minus "
                f"{CLASSIFIER_JOB!r} {sorted(needed)} (only in aggregates: {sorted(listed - needed)}; "
                f"only in needs: {sorted(needed - listed)}); refused",
            )
        guard = JobGuard.parse(agg_job.raw.get("if"), frozenset())
        if isinstance(guard, str) or guard.kind is not JobGuardKind.ALWAYS:
            refuse(
                ErrorKind.AGGREGATOR_NOT_ALWAYS, ctx,
                f"aggregator job {agg_job.job_id!r} has `if:` {agg_job.raw.get('if')!r}, not `always()` — a "
                "skipped aggregator reports as passing; refused",
            )
    return typed


_MATRIX_SUFFIX = re.compile(r" \(.*\)$", re.DOTALL)


def check_context_stems(wfs: WorkflowSet, errors: list[str]) -> None:
    """Every produced context names one job, over every workflow, plumbing
    included. A context's stem is its name with the ` (…)` matrix suffix
    removed; two workflows never share a stem, and within one workflow a
    stem shared by several jobs is admitted only when every context of it
    carries a suffix (never a bare `x` beside an `x (…)`)."""
    by_ctx: dict[str, list[tuple[str, str]]] = {}
    by_stem: dict[str, list[tuple[str, str, bool]]] = {}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            where = f"{wf.fname} job {wj.job_id!r}"
            for ctx in wj.contexts:
                by_ctx.setdefault(ctx, []).append((wf.fname, where))
                stem = _MATRIX_SUFFIX.sub("", ctx)
                by_stem.setdefault(stem, []).append((wf.fname, where, stem == ctx))
    for ctx, wheres in sorted(by_ctx.items()):
        if len(wheres) > 1:
            errors.append(ManifestError(
                ErrorKind.CONTEXT_DUPLICATE, wheres[0][0], f"context {ctx!r}",
                f"is produced by {len(wheres)} jobs ({', '.join(w for _, w in wheres)}); a required context must resolve "
                "to exactly one producer — give each job a unique `name:`",
            ).render())
    for stem, uses in sorted(by_stem.items()):
        files = sorted({f for f, _, _ in uses})
        jobs = sorted({w for _, w, _ in uses})
        if len(files) > 1 or (len(jobs) > 1 and any(bare for _, _, bare in uses)):
            errors.append(ManifestError(
                ErrorKind.CONTEXT_STEM_SHARED, files[0], f"context stem {stem!r}",
                f"is the name of {len(jobs)} jobs ({', '.join(jobs)}); a context stem names one job "
                "across every workflow — give each job a unique `name:`",
            ).render())


# The contexts GitHub evaluates in a workflow-level `env:` and in a job-level
# `env:`. Any other context there (`runner`, `steps`, `env`, `job`) makes the
# workflow file invalid: GitHub refuses to start it, so no job runs and no
# required context is ever produced.
_WORKFLOW_ENV_CONTEXTS = frozenset({"github", "secrets", "inputs", "vars"})
_JOB_ENV_CONTEXTS = _WORKFLOW_ENV_CONTEXTS | {"needs", "strategy", "matrix"}
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_CONTEXT_REF = re.compile(r"(?<![\w.'\"])([A-Za-z_][\w-]*)\s*[.\[]")


def _env_context_refusals(fname: str, where: str, env: object, allowed: frozenset[str], errors: list[str]) -> None:
    if not isinstance(env, dict):
        return
    for key, value in env.items():
        for expr in _EXPRESSION.findall(value if isinstance(value, str) else ""):
            for ctx in sorted({m.group(1) for m in _CONTEXT_REF.finditer(expr)} - allowed):
                errors.append(ManifestError(
                    ErrorKind.ENV_CONTEXT_UNAVAILABLE, fname, f"{where} env {key!r}",
                    f"reads the `{ctx}` context, which GitHub does not evaluate there (only "
                    f"{', '.join(sorted(allowed))}); the workflow file is invalid and no job starts — "
                    "move the value to a step-level `env:` or derive it inside the step",
                ).render())


def check_env_contexts(wfs: WorkflowSet, errors: list[str]) -> None:
    """Every workflow-level and job-level `env:` value reads only the contexts
    GitHub evaluates at that level."""
    for wf in wfs.workflows:
        _env_context_refusals(wf.fname, "workflow", wf.doc.get("env"), _WORKFLOW_ENV_CONTEXTS, errors)
        for wj in wf.jobs:
            _env_context_refusals(wf.fname, f"job {wj.job_id!r}", wj.raw.get("env"), _JOB_ENV_CONTEXTS, errors)


# ---- Check 1c: a required context reads green only if its decider ran ----
#
# GitHub reports a skipped job, and a skipped step, as passing. The jobs held
# here (`required_jobs`) are every job producing a `gate`, `gate-external` or
# `nightly-gate` context, every job such a context `aggregates`, and the
# transitive `needs` closure of both, in every workflow. Each one's `if:` is a
# closed `JobGuard`; each of its steps' `if:` a closed `StepGuard`; and each
# job reporting a required context (directly or as an aggregated job) holds a
# decider step under a guard whose absent input means "run".

REQUIRED_DISPOSITIONS = frozenset({"gate", "gate-external", "nightly-gate"})


def _one_condition(raw: object) -> gha_expr.Expr | str:
    """An `if:` value as exactly one expression covering the whole text,
    whitespace included, or why it is not one (any text beside a `${{ }}`,
    a blank too, makes a format string, which is always truthy)."""
    if not isinstance(raw, str):
        return f"is not a string ({type(raw).__name__}: {raw!r})"
    text = raw
    parsed = gha_expr.parse_condition(text)
    if isinstance(parsed, gha_expr.Refusal):
        return f"is outside the expression grammar ({parsed.why})"
    if len(parsed.exprs) != 1 or parsed.spans[0] != (0, len(text)):
        return "is not one expression covering the whole value"
    return parsed.exprs[0]


def _render(e: gha_expr.Expr) -> str:
    """`e` written back as an expression (for refusal text only)."""
    if isinstance(e, gha_expr.Literal):
        return repr(e.value) if e.is_string else str(e.value).lower()
    if isinstance(e, gha_expr.ContextRef):
        return ".".join([e.ctx, *(s.name if isinstance(s, gha_expr.Prop) else "[…]" for s in e.path)])
    if isinstance(e, gha_expr.Call):
        return f"{e.name}({', '.join(_render(a) for a in e.args)})"
    if isinstance(e, gha_expr.Unary):
        return f"{e.op}{_render(e.operand)}"
    if isinstance(e, gha_expr.Binary):
        return f"({_render(e.left)} {e.op} {_render(e.right)})"
    return "<expression>"


def _flatten(e: gha_expr.Expr, op: str) -> list[gha_expr.Expr]:
    """The operands of a chain of `op` (`a op b op c`, any grouping)."""
    if isinstance(e, gha_expr.Binary) and e.op == op:
        return [*_flatten(e.left, op), *_flatten(e.right, op)]
    return [e]


def _ref_compare(e: gha_expr.Expr, op: str, literal: str) -> tuple[str, ...] | None:
    """The dotted path of `<context>.<prop>... <op> '<literal>'` — a plain
    context reference on the left, the string literal on the right — or
    None for any other shape."""
    if not (
        isinstance(e, gha_expr.Binary)
        and e.op == op
        and isinstance(e.left, gha_expr.ContextRef)
        and isinstance(e.right, gha_expr.Literal)
        and e.right.is_string
        and e.right.value == literal
        and all(isinstance(s, gha_expr.Prop) for s in e.left.path)
    ):
        return None
    return (e.left.ctx, *(s.name for s in e.left.path))  # type: ignore[union-attr]


def _changes_output_is_true(e: gha_expr.Expr) -> str | None:
    """`<out>` of `needs.changes.outputs.<out> == 'true'`, else None."""
    path = _ref_compare(e, "==", "true")
    if path is None or len(path) != 4 or path[:3] != ("needs", CLASSIFIER_JOB, "outputs"):
        return None
    return path[3]


class JobGuardKind(enum.Enum):
    UNCONDITIONAL = "unconditional"
    ALWAYS = "always"
    PHASE = "phase"
    PR_ONLY = "pr-only"


@dataclass(frozen=True)
class JobGuard:
    """A required job's `if:`, one of a closed set.

    `UNCONDITIONAL`: no `if:`. `ALWAYS`: exactly `always()`, only on a phase
    verdict (checked by `check_required_guards`). `PHASE`: exactly
    `needs.changes.outputs.<phase> == 'true'` conjoined with zero or more
    `needs.changes.outputs.<scope> == 'true'`, optionally disjoined as a
    whole with `needs.changes.outputs.release_only == 'true'`, every output
    one the workflow's `changes` job declares. `PR_ONLY`: exactly
    `github.event_name == 'pull_request'`. Anything else is refused.
    """

    kind: JobGuardKind
    phase: str | None = None
    scopes: tuple[str, ...] = ()
    release_only: bool = False

    @staticmethod
    def parse(raw: object, changes_outputs: frozenset[str]) -> JobGuard | str:
        """The guard of a job whose `if:` is `raw` (None when absent), or why
        it is none. `changes_outputs` are the declared outputs of the
        workflow's `changes` job (empty when it has none)."""
        if raw is None:
            return JobGuard(JobGuardKind.UNCONDITIONAL)
        e = _one_condition(raw)
        if isinstance(e, str):
            return f"`if:` {raw!r} {e}"
        if isinstance(e, gha_expr.Call) and e.name == "always" and not e.args:
            return JobGuard(JobGuardKind.ALWAYS)
        if _ref_compare(e, "==", "pull_request") == ("github", "event_name"):
            return JobGuard(JobGuardKind.PR_ONLY)
        disjuncts = _flatten(e, "||")
        release_only = False
        if len(disjuncts) == 2 and _changes_output_is_true(disjuncts[1]) == _RELEASE_ONLY_OUTPUT:
            release_only = True
        elif len(disjuncts) != 1:
            return f"`if:` {raw!r} is not one phase conjunction (plus at most the release-only disjunct)"
        names: list[str] = []
        for c in _flatten(disjuncts[0], "&&"):
            out = _changes_output_is_true(c)
            if out is None:
                return f"`if:` {raw!r} has the unadmitted conjunct `{_render(c)}`"
            names.append(out)
        missing = sorted({*names, *([_RELEASE_ONLY_OUTPUT] if release_only else [])} - changes_outputs)
        if missing:
            return f"`if:` {raw!r} reads `changes` output(s) {missing}, which no `changes` job of the workflow declares"
        phase, scopes = names[0], tuple(names[1:])
        if phase not in PHASE_EXCLUDES:
            return f"`if:` {raw!r} opens with `{phase}`, not a phase output {sorted(PHASE_EXCLUDES)}"
        bad = [s for s in scopes if s in PHASE_EXCLUDES or s == _RELEASE_ONLY_OUTPUT]
        if bad:
            return f"`if:` {raw!r} conjoins {bad} as scopes; a scope is a `changes` output that is neither a phase nor release_only"
        return JobGuard(JobGuardKind.PHASE, phase, scopes, release_only)


class StepGuardKind(enum.Enum):
    UNCONDITIONAL = "unconditional"
    ALWAYS = "always"
    RELEASE_ONLY_RUN = "release-only-run"
    RELEASE_ONLY_NOOP = "release-only-noop"
    CLASSIFIER_RUN = "classifier-run"
    CLASSIFIER_NOOP = "classifier-noop"
    PREP_SUCCEEDED = "prep-succeeded"
    MAIN_SAVE = "main-save"


# The guards a decider step may run under: each runs the step whenever its
# input is absent or empty.
DECIDER_GUARDS = frozenset({StepGuardKind.UNCONDITIONAL, StepGuardKind.RELEASE_ONLY_RUN, StepGuardKind.CLASSIFIER_RUN})


@dataclass(frozen=True)
class StepGuard:
    """A step `if:` inside a required job, one of a closed set.

    `UNCONDITIONAL`: no `if:`. `ALWAYS`: exactly `always()` — it never skips
    the step, so it is admitted on a cleanup or upload step, never on the
    decider. `RELEASE_ONLY_RUN`/`RELEASE_ONLY_NOOP`:
    `needs.changes.outputs.release_only != 'true'` / `== 'true'`.
    `CLASSIFIER_RUN`/`CLASSIFIER_NOOP`: `steps.<ref>.outputs.<scope> !=
    'false'` / `== 'false'`, so an absent classifier output means run.
    `PREP_SUCCEEDED`: `needs.<ref>.result == 'success'`. `MAIN_SAVE`:
    `github.ref == 'refs/heads/main'` conjoined with at most one
    `CLASSIFIER_RUN` term (`ref`, `scope`) and at most one
    `steps.<hit>.outputs.cache-hit != 'true'`, admitted only on a step that
    saves a cache (a `CACHE_WRITERS` row with `main_if`), which decides
    nothing. Where `ref` and `hit` must point, and the pairing rules, are
    checked by `check_required_guards`.
    """

    kind: StepGuardKind
    ref: str | None = None
    scope: str | None = None
    hit: str | None = None

    @staticmethod
    def parse(raw: object) -> StepGuard | str:
        if raw is None:
            return StepGuard(StepGuardKind.UNCONDITIONAL)
        e = _one_condition(raw)
        if isinstance(e, str):
            return f"`if:` {raw!r} {e}"
        if isinstance(e, gha_expr.Call) and e.name == "always" and not e.args:
            return StepGuard(StepGuardKind.ALWAYS)
        release = ("needs", CLASSIFIER_JOB, "outputs", _RELEASE_ONLY_OUTPUT)
        if _ref_compare(e, "!=", "true") == release:
            return StepGuard(StepGuardKind.RELEASE_ONLY_RUN, CLASSIFIER_JOB)
        if _ref_compare(e, "==", "true") == release:
            return StepGuard(StepGuardKind.RELEASE_ONLY_NOOP, CLASSIFIER_JOB)
        for op, kind in (("!=", StepGuardKind.CLASSIFIER_RUN), ("==", StepGuardKind.CLASSIFIER_NOOP)):
            path = _ref_compare(e, op, "false")
            if path is not None and len(path) == 4 and path[0] == "steps" and path[2] == "outputs":
                return StepGuard(kind, path[1], path[3])
        path = _ref_compare(e, "==", "success")
        if path is not None and len(path) == 3 and path[0] == "needs" and path[2] == "result":
            return StepGuard(StepGuardKind.PREP_SUCCEEDED, path[1])
        terms = _flatten(e, "&&")
        main = [t for t in terms if _ref_compare(t, "==", DEFAULT_BRANCH_REF) == ("github", "ref")]
        if len(main) == 1:
            run: tuple[str, ...] | None = None
            hit: tuple[str, ...] | None = None
            for t in terms:
                if t is main[0]:
                    continue
                p = _ref_compare(t, "!=", "false")
                if run is None and p is not None and len(p) == 4 and p[0] == "steps" and p[2] == "outputs":
                    run = p
                    continue
                p = _ref_compare(t, "!=", "true")
                if hit is None and p is not None and len(p) == 4 and p[0] == "steps" and p[2:] == ("outputs", "cache-hit"):
                    hit = p
                    continue
                return f"`if:` {raw!r} is not an admitted step guard"
            return StepGuard(
                StepGuardKind.MAIN_SAVE, None if run is None else run[1], None if run is None else run[3],
                None if hit is None else hit[1],
            )
        return f"`if:` {raw!r} is not an admitted step guard"


# Required jobs whose decider is an inline `run:` script (or a
# `SCRIPT_ACTIONS` action's `with.run` script) rather than a listed tool,
# the phase verdict, or a command a manifest `local:` block mirrors:
# (workflow, job) -> the decider step's `name:` (its whole trimmed `run:`
# text when it has no name), which exactly one step of the job carries. A
# row whose job is not required, whose step is missing, or whose job already
# holds one of those deciders is refused as stale.
INLINE_DECIDERS: dict[tuple[str, str], str] = {
    ("admission-sandbox.yml", "freebsd-x64"): "Run admission jail inside FreeBSD VM",
    ("admission-sandbox.yml", "linux-arm64-jail"): "Run admission jail",
    ("admission-sandbox.yml", "linux-x64-jail"): "Run admission jail",
    ("admission-sandbox.yml", "macos-arm64-jail"): "Run admission jail",
    ("ci.yml", "android-shell-build"): "Assemble the generated Android shells",
    ("ci.yml", "asan"): "ASAN shard ${{ matrix.shard }}/6 (build-std, instrumented std)",
    ("ci.yml", "browser-e2e"): "Run Playwright specs (geo + clipboard, layout fill, focus across patch, csp styles, install offer)",
    ("ci.yml", "build-tools"): "Build ipe and the doc/golden regenerator binaries",
    ("ci.yml", "doc-examples-run"): "Build and run every annotated doc-string example",
    ("ci.yml", "e2e"): "E2E shard ${{ matrix.shard }} (THE SEAL — build+run emitted Rust)",
    ("ci.yml", "linux-arm64-tier2"): "audit_native fail-closed refuse-to-certify on aarch64",
    ("ci.yml", "linux-x64-tier2"): "audit_native E2E through the real Linux jail",
    ("ci.yml", "release-targets-run"): "Check ipe + ipe-ffi-inspector",
    ("ci.yml", "seal-modset-vendored"): "Run seal_modset under the vendored emit model",
    ("ci.yml", "seal-slice-cover"): "Prove the e2e shards partition the archived test set",
    ("ci.yml", "seal-smoke-run"): "Emit + build + run (examples/shapes/non-tea/hello-world)",
    ("ci.yml", "shapes-examples"): "Check + emit + build every first-party shape",
    ("ci.yml", "test-run"): (
        'cargo nextest run --archive-file nextest.tar.zst --workspace-remap . --partition "count:$SHARD/4" --profile ci'
    ),
    ("ci.yml", "tsan"): "TSAN (build-std, concurrency-bearing crates)",
    ("ci.yml", "windows-check"): "cargo check --locked -p ipe -p ipe_fs_open -p ipe_sandbox --all-targets",
    ("ci.yml", "windows-test"): "Test the transfer containment and linkable build directory on Windows",
    ("playground.yml", "build"): "Build ipe-wasm (wasm32-unknown-unknown)",
    ("playground.yml", "playground-jail-run"): "Run jail-runner tests (unit + sandbox security proofs)",
    ("static.yml", "linux-cfree-gate"): "C-free refusal gates",
    ("static.yml", "linux-static-x64"): "cargo audit (emitted lockfile)",
    ("toolchain-emit.yml", "toolchain-emit"): "Emit and build the default app on ${{ matrix.channel }}, warnings denied",
    ("trust-root-diff.yml", "trust-root-diff"): "Judge the PR against the trusted CODEOWNERS",
}
@dataclasses.dataclass(frozen=True)
class ScriptAction:
    """A third-party action an `INLINE_DECIDERS` step may run its script
    through: the exact `with:` inputs admitted (an input that can turn a
    failed script green, such as `debug-on-error`, is never one) and why the
    pinned source fails the step when the script exits non-zero."""

    inputs: frozenset[str]
    why: str


# The actions an inline decider may be (exact `uses:`, pinned to a commit).
# A row whose `uses:` is not pinned, whose `why` is empty, or that no
# inline decider runs is refused.
SCRIPT_ACTIONS: dict[str, ScriptAction] = {
    "vmactions/freebsd-vm@811efaaac0668df8bfb8308c3ec997b5ab50037b": ScriptAction(
        inputs=frozenset({"sync-time", "disable-cache", "prepare", "run"}),
        why=(
            "the pinned `index.js` runs `with.run` through `execSSH(runCmd, sshConfig)` with `ignoreReturn` "
            "false: a non-zero ssh exit throws, and `main` ends in `core.setFailed` plus `process.exit(1)`; "
            "only `debug-on-error: true` catches the throw, and that input is not admitted"
        ),
    ),
}


# Required jobs that report green without running their decider, each with
# the reason; exempt from the step-guard and decider rules (never from the
# job-guard rule). A row whose job is not required, or that would pass
# without the exemption, is refused as stale.
KNOWN_SKIP_AS_PASS: dict[tuple[str, str], str] = {
    ("admission-sandbox.yml", "windows-x64"): (
        "GitHub-hosted windows-2022 runners provide no Windows-container Docker daemon, so the jail steps "
        "run only under `steps.winctr.outputs.available == 'true'` (issue #186)"
    ),
}


# The env a step running a mirrored command reads, merged over workflow, job
# and step `env:`: key -> the exact values admitted. Any other key (a
# `CARGO_ALIAS_CLIPPY: check` turns `cargo clippy` into `cargo check`), or
# another value (`RUSTFLAGS: --cap-lints=allow`), runs a command its `local:`
# twin does not; a row no such step reads is refused as stale.
MIRRORED_STEP_ENV: dict[str, frozenset[str]] = {
    "CARGO_INCREMENTAL": frozenset({"0"}),
    "CARGO_TERM_COLOR": frozenset({"always"}),
    "IPE_BIN": frozenset({"${{ runner.temp }}/ipe-release/ipe"}),
    "IPE_E2E": frozenset({"1"}),
    "IPE_ORACLE_SHARED_TARGET": frozenset({"${{ github.workspace }}/.cache/oracle-shared-target"}),
    "IPE_RUNTIME_DIR": frozenset({"${{ github.workspace }}/src/runtime/rust/src"}),
    "RUSTFLAGS": frozenset({"-C link-arg=-fuse-ld=mold"}),
}
# Runner labels whose default shell (no `shell:` anywhere) is `bash -e`, which
# stops a script at its first failed command; pwsh reports only the last one.
BASH_DEFAULT_RUNNER_PREFIXES = ("ubuntu-", "macos-")


def _step_key(st: Step) -> str:
    """How `INLINE_DECIDERS` names a step: its `name:`, else its whole
    trimmed `run:` text."""
    return st.name if st.name is not None else shell_lex.trim(st.run or "")


def required_jobs(wfs: WorkflowSet, entries: list[ManifestEntry]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """(`reporting`, `held`): the (workflow, job) pairs that report a
    required context — its producers, and the jobs its entry aggregates —
    and those plus their transitive `needs` closure."""
    producing = _producing_jobs(wfs)
    reporting: set[tuple[str, str]] = set()
    for e in entries:
        if e.disposition not in REQUIRED_DISPOSITIONS:
            continue
        for wf, wj in producing.get(e.context, []):
            reporting.add((wf.fname, wj.job_id))
        if e.producer is not None and wfs.get(e.producer) is not None:
            reporting.update((e.producer, a) for a in e.aggregates if wfs.get(e.producer).job(a) is not None)
    held = set(reporting)
    pending = list(reporting)
    while pending:
        fname, jid = pending.pop()
        wj = wfs.get(fname).job(jid)
        for n in wj.needs if wj is not None else ():
            if (fname, n) not in held:
                held.add((fname, n))
                pending.append((fname, n))
    return reporting, held


def _changes_outputs(wf: Workflow) -> frozenset[str]:
    changes = wf.job(CLASSIFIER_JOB)
    outputs = changes.raw.get("outputs") if changes is not None else None
    return frozenset(str(k) for k in outputs) if isinstance(outputs, dict) else frozenset()


def _mirrored_commands(wf: Workflow, wj: WorkflowJob, entries: list[ManifestEntry], locals_: dict) -> set[tuple[Argv, str]]:
    """The (argv, cwd) pairs a manifest `local:` block mirrors exactly (no
    `differs:`) for an entry this job reports."""
    import local_gate  # noqa: PLC0415  # sibling module; sys.path holds this dir

    out: set[tuple[Argv, str]] = set()
    for e in entries:
        if e.producer != wf.fname or not (e.context in wj.contexts or wj.job_id in e.aggregates):
            continue
        disp = locals_.get(e.context)
        if isinstance(disp, local_gate.RunLocal):
            out.update((local_gate.ci_argv(c), c.cwd) for c in disp.commands if c.differs is None)
    return out


def _step_ci_lines(wf: Workflow, wj: WorkflowJob, st: Step) -> list:
    """The command lines of `st` as `local_gate.ci_lines` reads them (no
    second mirror grammar), with the job's and workflow's env and defaults."""
    import local_gate  # noqa: PLC0415

    job = {k: v for k, v in wj.raw.items() if k != "steps"}
    doc = {k: wf.doc[k] for k in ("env", "defaults") if k in wf.doc}
    doc["jobs"] = {wj.job_id: {**job, "steps": [st.raw]}}
    return local_gate.ci_lines(doc, wj.job_id, [])


def _mirror_argv(argv: tuple[str, ...]) -> tuple[str, ...]:
    """`argv` without the flags CI adds for its runner (`CI_ONLY_FLAGS`)."""
    import local_gate  # noqa: PLC0415

    return tuple(t for t in argv if t not in local_gate.CI_ONLY_FLAGS)


def _step_cwd(wf: Workflow, wj: WorkflowJob, st: Step) -> str:
    """The working directory `local_gate.ci_lines` gives `st`'s lines."""
    import local_gate  # noqa: PLC0415

    default = local_gate._default_working_directory(wj.raw) or local_gate._default_working_directory(wf.doc) or "."
    return os.path.normpath(str(st.raw.get("working-directory", default)))


def _is_mirrored(wf: Workflow, wj: WorkflowJob, st: Step, mirrored: set[tuple[Argv, str]]) -> bool:
    """Whether `st` runs a command a `local:` block mirrors, as the mirror
    reads its lines or as bash reads its commands (`cmd || true` is one
    line to the mirror, and holds the mirrored command to bash)."""
    import local_gate  # noqa: PLC0415

    if not mirrored or st.run is None or st.uses is not None:
        return False
    if any((_mirror_argv(ln.argv), ln.cwd) in mirrored for ln in _step_ci_lines(wf, wj, st)):
        return True
    cwd = _step_cwd(wf, wj, st)
    cmds = shell_lex.split_commands(local_gate.canon_expr(st.run))
    return any((_mirror_argv(tuple(c.words)), cwd) in mirrored for c in cmds)


def _run_shell(wf: Workflow, wj: WorkflowJob, st: Step) -> str | None:
    """The `shell:` a `run:` step runs under: its own, else the job's, else
    the workflow's `defaults.run.shell` (check 7 admits only bare names)."""
    if "shell" in st.raw:
        return str(st.raw["shell"])
    for doc in (wj.raw, wf.doc):
        defaults = doc.get("defaults")
        run = defaults.get("run") if isinstance(defaults, dict) else None
        if isinstance(run, dict) and "shell" in run:
            return str(run["shell"])
    return None


def _mirrored_step_flaw(
    wf: Workflow, wj: WorkflowJob, st: Step, mirrored: set[tuple[Argv, str]],
    env_rows: dict[str, frozenset[str]], used_env: set[tuple[str, str]],
) -> str | None:
    """Why `st`, a step running a mirrored command, could exit 0 after that
    command failed, or run it other than its `local:` twin does; None when
    sound. Sound means: no `continue-on-error:`; the commands bash reads in
    the script are the lines the mirror reads, word for word and in order (a
    comment ending in a backslash, a quote across lines, `||`, `;`, `&`, a
    pipe, a redirection or a subshell each split the two readings apart),
    and each is mirrored, so no `set +e`, `trap` or `exit` line runs; a
    script of several commands runs under a shell that stops at the first
    failure; and every env key it reads holds a `MIRRORED_STEP_ENV` value."""
    import local_gate  # noqa: PLC0415

    if "continue-on-error" in st.raw:
        return "carries `continue-on-error:`, so a failed mirrored command reports as passing"
    text = local_gate.canon_expr(st.run or "")
    for line in local_gate._logical_lines(text):
        try:
            shlex.split(line, comments=True)
        except ValueError:
            return f"has the line {line.strip()!r}, which the mirror cannot split into words"
    lines = _step_ci_lines(wf, wj, st)
    cmds = shell_lex.split_commands(text)
    if any(c.writes or c.heredoc or c.herestring or c.pipe_source is not None or c.subshell for c in cmds):
        return "redirects, pipes or nests a command, so the step's exit status need not be the mirrored command's"
    if [tuple(c.words) for c in cmds] != [ln.argv for ln in lines]:
        return (
            "is read by bash as other commands than the mirror reads (a separator, a comment continuation "
            "or a quote across lines)"
        )
    for ln in lines:
        if (_mirror_argv(ln.argv), ln.cwd) not in mirrored:
            return f"runs {shlex.join(ln.argv)!r} (cwd {ln.cwd!r}), which no `local:` block mirrors"
    if len(lines) > 1:
        shell = _run_shell(wf, wj, st)
        runs_on = wj.raw.get("runs-on")
        bash_default = shell is None and isinstance(runs_on, str) and runs_on.startswith(BASH_DEFAULT_RUNNER_PREFIXES)
        if shell != "bash" and not bash_default:
            return (
                f"runs {len(lines)} commands under shell {shell!r} on {runs_on!r}, which need not stop at the "
                "first failed one (only `bash`, or no `shell:` on an Ubuntu or macOS runner, does)"
            )
    env = {
        **local_gate._mapping(wf.doc.get("env")),
        **local_gate._mapping(wj.raw.get("env")),
        **local_gate._mapping(st.raw.get("env")),
    }
    for key, value in sorted(env.items()):
        admitted = {local_gate.canon_expr(v) for v in env_rows.get(key, frozenset())}
        if value not in admitted:
            return f"reads env {key}={value!r}, which no `MIRRORED_STEP_ENV` row admits"
        used_env.add((key, value))
    return None


class DeciderKind(enum.Enum):
    TOOL = "listed verdict tool"
    PHASE_VERDICT = "phase verdict"
    LOCAL_MIRRORED = "local-mirrored command"
    CLASSIFIER = "classifier of the `changes` job"


def _decider_kind(
    wf: Workflow, wj: WorkflowJob, st: Step, mirrored: set[tuple[Argv, str]],
    env_rows: dict[str, frozenset[str]] | None = None,
) -> DeciderKind | None:
    """What makes `st` a decider of its job, if anything. A step carrying
    `continue-on-error:` decides nothing, save the `changes` job's advisory
    classifier, whose crash leaves its outputs unset (every consumer then
    runs everything); a mirrored step decides only when `_mirrored_step_flaw`
    finds none."""
    if st.uses == PHASE_VERDICT_ACTION:
        return DeciderKind.PHASE_VERDICT if "continue-on-error" not in st.raw else None
    call = tool_call(st.run) if st.run is not None and st.uses is None else None
    if call is not None:
        name = TREE_FILE_RE.fullmatch(call[1]).group(1)  # type: ignore[union-attr]
        role = tool_role(name, call[2])
        if role is ToolRole.VERDICT and "continue-on-error" not in st.raw:
            return DeciderKind.TOOL
        if role is ToolRole.ADVISORY and wj.job_id == CLASSIFIER_JOB and st.raw.get("continue-on-error", True) is True:
            return DeciderKind.CLASSIFIER
        return None
    rows = MIRRORED_STEP_ENV if env_rows is None else env_rows
    if _is_mirrored(wf, wj, st, mirrored) and _mirrored_step_flaw(wf, wj, st, mirrored, rows, set()) is None:
        return DeciderKind.LOCAL_MIRRORED
    return None


def _inline_decider(st: Step, actions: dict[str, "ScriptAction"]) -> str | None:
    """Why `st` lacks an inline-script decider's shape, or None: a `run:`
    script, or a `SCRIPT_ACTIONS` action (exact pinned `uses:`) whose
    `with:` keys its row admits and whose `with.run` is a script; never
    with `continue-on-error:`."""
    if "continue-on-error" in st.raw:
        return "carries `continue-on-error:`"
    if st.uses is None:
        if st.run is None:
            return "runs no script"
        return None if shell_lex.split_commands(st.run) else "runs an empty script"
    row = actions.get(st.uses)
    if row is None:
        return f"runs the action {st.uses!r}, which no `SCRIPT_ACTIONS` row admits as a script runner"
    with_ = st.raw.get("with")
    if not isinstance(with_, dict) or not isinstance(with_.get("run"), str):
        return f"runs {st.uses!r} without a `with.run` script"
    extra = sorted(str(k) for k in with_ if k not in row.inputs)
    if extra:
        return f"passes {st.uses!r} the inputs {extra}, which its `SCRIPT_ACTIONS` row does not admit"
    if not shell_lex.split_commands(with_["run"]):
        return f"runs {st.uses!r} with an empty `with.run` script"
    return None


def check_required_guards(
    wfs: WorkflowSet,
    entries: list[ManifestEntry],
    raw_entries: list,
    errors: list[str],
    inline: dict[tuple[str, str], str] | None = None,
    known_skips: dict[tuple[str, str], str] | None = None,
    actions: dict[str, ScriptAction] | None = None,
    stale: bool = True,
    env_rows: dict[str, frozenset[str]] | None = None,
) -> None:
    """Check 1c (see the module docstring). `stale` off skips the unused
    `SCRIPT_ACTIONS` and `MIRRORED_STEP_ENV` row rules (a probe over one
    workflow)."""
    import local_gate  # noqa: PLC0415

    inline = INLINE_DECIDERS if inline is None else inline
    known_skips = KNOWN_SKIP_AS_PASS if known_skips is None else known_skips
    actions = SCRIPT_ACTIONS if actions is None else actions
    env_rows = MIRRORED_STEP_ENV if env_rows is None else env_rows
    used_env: set[tuple[str, str]] = set()
    locals_ = local_gate.parse_manifest_locals([e for e in raw_entries if isinstance(e, dict)], [])
    reporting, held = required_jobs(wfs, entries)

    def refuse(kind: ErrorKind, fname: str, path: str, detail: str) -> None:
        errors.append(ManifestError(kind, fname, path, detail).render())

    spec_decided: set[tuple[str, str]] = set()
    used_actions: set[str] = set()
    for fname, jid in sorted(held):
        wf = wfs.get(fname)
        wj = wf.job(jid) if wf is not None else None
        if wf is None or wj is None:
            continue
        jpath = f"job {jid!r}"
        guard = JobGuard.parse(wj.raw.get("if"), _changes_outputs(wf))
        if isinstance(guard, str):
            refuse(ErrorKind.JOB_GUARD_UNADMITTED, fname, jpath, f"{guard} — a skipped job reports as passing; refused")
        elif guard.kind is JobGuardKind.PHASE and CLASSIFIER_JOB not in wj.needs:
            refuse(ErrorKind.JOB_GUARD_UNADMITTED, fname, jpath, f"reads `{CLASSIFIER_JOB}` outputs but does not need it; refused")
        elif guard.kind is JobGuardKind.ALWAYS and not _is_phase_verdict(wj):
            refuse(
                ErrorKind.JOB_GUARD_UNADMITTED, fname, jpath,
                "runs under `always()` but is no phase verdict (a `uses: "
                f"{PHASE_VERDICT_ACTION}` step whose `results` names every need in order); refused",
            )
        if "continue-on-error" in wj.raw:
            refuse(
                ErrorKind.JOB_MASKED, fname, jpath,
                f"carries a job-level `continue-on-error: {wj.raw['continue-on-error']!r}` — a failed run of a "
                "required job (or of a job one transitively needs) then reports as passing; refused",
            )
        if (fname, jid) in known_skips:
            continue
        steps = _typed_steps(wj.raw, f"{fname}: {jpath}", [])
        guards: list[StepGuard | None] = []
        for i, st in enumerate(steps):
            spath = f"{jpath} step {i + 1} ({st.label!r})"
            g = StepGuard.parse(st.raw.get("if"))
            if isinstance(g, str):
                refuse(ErrorKind.STEP_GUARD_UNADMITTED, fname, spath, f"{g} — a skipped step reports as passing; refused")
                guards.append(None)
                continue
            why = _step_guard_context(g, wj, st, steps[:i])
            if why is not None:
                refuse(ErrorKind.STEP_GUARD_UNADMITTED, fname, spath, f"{why}; refused")
                guards.append(None)
                continue
            guards.append(g)
        run_scopes = {
            (g.ref, g.scope) for g in guards
            if g is not None and (g.kind is StepGuardKind.CLASSIFIER_RUN or (g.kind is StepGuardKind.MAIN_SAVE and g.scope))
        }
        noop_scopes = {(g.ref, g.scope) for g in guards if g is not None and g.kind is StepGuardKind.CLASSIFIER_NOOP}
        for ref, scope in sorted(run_scopes ^ noop_scopes):
            refuse(
                ErrorKind.CLASSIFIER_UNPAIRED, fname, jpath,
                f"guards steps on `steps.{ref}.outputs.{scope}` without both the `!= 'false'` run form and the "
                "`== 'false'` no-op form; refused",
            )
        if (fname, jid) not in reporting:
            continue
        mirrored = _mirrored_commands(wf, wj, entries, locals_)
        for i, st in enumerate(steps):
            if not _is_mirrored(wf, wj, st, mirrored):
                continue
            flaw = _mirrored_step_flaw(wf, wj, st, mirrored, env_rows, used_env)
            if flaw is not None:
                refuse(
                    ErrorKind.MIRRORED_STEP_UNADMITTED, fname, f"{jpath} step {i + 1} ({st.label!r})",
                    f"runs a command a `local:` block mirrors but {flaw}; refused",
                )
        decided = False
        for st, g in zip(steps, guards):
            if g is None or g.kind not in DECIDER_GUARDS:
                continue
            if _decider_kind(wf, wj, st, mirrored, env_rows) is not None:
                decided = True
                spec_decided.add((fname, jid))
                break
        key = inline.get((fname, jid))
        if not decided and key is not None:
            hits = [(st, g) for st, g in zip(steps, guards) if _step_key(st) == key]
            if len(hits) > 1:
                refuse(
                    ErrorKind.DECIDER_ROW_AMBIGUOUS, fname, jpath,
                    f"has {len(hits)} steps named {key!r}, the step its `INLINE_DECIDERS` row names; a row binds "
                    "exactly one step, refused",
                )
            elif hits:
                st, g = hits[0]
                bad = _inline_decider(st, actions)
                if bad is not None:
                    refuse(
                        ErrorKind.INLINE_DECIDER_UNADMITTED, fname, jpath,
                        f"its `INLINE_DECIDERS` step {key!r} {bad}; refused",
                    )
                elif g is not None and g.kind in DECIDER_GUARDS:
                    decided = True
                    used_actions.add(st.uses or "")
        if not decided:
            refuse(
                ErrorKind.NO_DECIDER, fname, jpath,
                "reports a required context but holds no decider (a listed verdict tool, the phase verdict, a "
                "command a `local:` block mirrors, or its `INLINE_DECIDERS` script step) under an unconditional, "
                "release-only-run or classifier-run guard — its context could read green with nothing run; refused",
            )
    for (fname, jid), key in sorted(inline.items()):
        if (fname, jid) not in reporting:
            refuse(ErrorKind.DECIDER_ROW_STALE, fname, f"job {jid!r}", "has an `INLINE_DECIDERS` row but reports no required context; remove the row")
        elif (fname, jid) in spec_decided:
            refuse(ErrorKind.DECIDER_ROW_STALE, fname, f"job {jid!r}", "has an `INLINE_DECIDERS` row but already holds a tool, phase-verdict or local-mirrored decider; remove the row")
        else:
            wj = wfs.get(fname).job(jid)
            if wj is not None and not any(_step_key(st) == key for st in _typed_steps(wj.raw, "", [])):
                refuse(ErrorKind.DECIDER_ROW_STALE, fname, f"job {jid!r}", f"has no step {key!r}, the step its `INLINE_DECIDERS` row names; refused")
    for uses, row in sorted(actions.items()):
        if not PINNED_REMOTE_USES_RE.match(uses):
            refuse(ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS", f"{uses!r} is not pinned to a commit; refused")
        elif not row.why.strip():
            refuse(ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS", f"{uses!r} names no reason its source fails on a failed script; refused")
        elif stale and uses not in used_actions:
            refuse(ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS", f"{uses!r} is run by no inline decider; remove the row")
    for key, values in sorted(env_rows.items()):
        for value in sorted(values):
            if stale and (key, local_gate.canon_expr(value)) not in used_env:
                refuse(
                    ErrorKind.MIRRORED_ENV_ROW_STALE, "verify-manifest.py", "MIRRORED_STEP_ENV",
                    f"{key}={value!r} is read by no mirrored step; remove the value",
                )
    for (fname, jid) in sorted(known_skips):
        if (fname, jid) not in held:
            refuse(ErrorKind.KNOWN_SKIP_ROW_STALE, fname, f"job {jid!r}", "has a `KNOWN_SKIP_AS_PASS` row but is no required job; remove the row")
            continue
        probe: list[str] = []
        rest = {k: v for k, v in known_skips.items() if k != (fname, jid)}
        own = {k: v for k, v in inline.items() if k[0] == fname}
        check_required_guards(
            _only_workflow(wfs, fname), entries, raw_entries, probe, own, rest, actions, stale=False, env_rows=env_rows
        )
        if not any(f"[{ErrorKind.STEP_GUARD_UNADMITTED.name}]" in p or f"[{ErrorKind.NO_DECIDER.name}]" in p for p in probe):
            refuse(ErrorKind.KNOWN_SKIP_ROW_STALE, fname, f"job {jid!r}", "has a `KNOWN_SKIP_AS_PASS` row but passes without it; remove the row")


def _only_workflow(wfs: WorkflowSet, fname: str) -> WorkflowSet:
    """`wfs` with the workflow `fname` alone (the stale-row probe of
    `KNOWN_SKIP_AS_PASS` asks only about the jobs of the row's workflow)."""
    return WorkflowSet(wfs.root, tuple(w for w in wfs.workflows if w.fname == fname), ())


def _is_phase_verdict(wj: WorkflowJob) -> bool:
    """Whether `wj` runs the phase-verdict action over exactly its needs, in
    order (check 11 pins the rest of its shape)."""
    want = " ".join(f"{n}=${{{{ needs.{n}.result }}}}" for n in wj.needs)
    for st in _typed_steps(wj.raw, "", []):
        with_ = st.raw.get("with")
        if st.uses == PHASE_VERDICT_ACTION and isinstance(with_, dict) and with_.get("results") == want:
            return True
    return False


def _step_guard_context(g: StepGuard, wj: WorkflowJob, st: Step, earlier: list[Step]) -> str | None:
    """Why a parsed step guard does not fit where it stands, or None."""
    if g.kind is StepGuardKind.MAIN_SAVE:
        row = cache_keys.cache_writer(st.uses)
        if not isinstance(row, cache_keys.CacheWriter) or not row.main_if:
            return "skips the step off `main`, which is admitted only on a step that saves a cache"
        if g.hit is not None and not any(
            e.raw.get("id") == g.hit and uses_action(e.uses, "actions/cache") for e in earlier
        ):
            return f"reads `steps.{g.hit}.outputs.cache-hit`, but no earlier step {g.hit!r} runs `actions/cache`"
        if g.ref is None:
            return None
    if g.kind in (StepGuardKind.RELEASE_ONLY_RUN, StepGuardKind.RELEASE_ONLY_NOOP) and CLASSIFIER_JOB not in wj.needs:
        return f"reads `{CLASSIFIER_JOB}` outputs but the job does not need it"
    if g.kind is StepGuardKind.PREP_SUCCEEDED and g.ref not in wj.needs:
        return f"reads `needs.{g.ref}.result` but the job does not need {g.ref!r}"
    if g.kind in (StepGuardKind.CLASSIFIER_RUN, StepGuardKind.CLASSIFIER_NOOP, StepGuardKind.MAIN_SAVE):
        flag = "--" + str(g.scope).replace("_", "-")
        for st in earlier:
            if st.raw.get("id") != g.ref:
                continue
            call = tool_call(st.run) if st.run is not None and st.uses is None else None
            if call is not None and call[1].endswith("/change_class.py") and flag in call[2]:
                return None
            break
        return f"reads `steps.{g.ref}.outputs.{g.scope}`, but no earlier step {g.ref!r} runs `change_class.py {flag}`"
    return None


def check_tool_invocations(
    wfs: WorkflowSet, errors: list[str], table: dict[str, dict[Argv, ToolRole]] | None = None, stale: bool = True
) -> None:
    """Check 1d (see the module docstring)."""
    table = TOOL_INVOCATIONS if table is None else table
    seen: set[tuple[str, Argv]] = set()
    for wf in wfs.workflows:
        for wj in wf.jobs:
            for i, st in enumerate(_typed_steps(wj.raw, "", [])):
                call = tool_call(st.run) if st.run is not None else None
                if call is None:
                    continue
                name = TREE_FILE_RE.fullmatch(call[1]).group(1)  # type: ignore[union-attr]
                argv = call[2]
                path = f"job {wj.job_id!r} step {i + 1} ({st.label!r})"
                shown = " ".join([f".github/ci/{name}", *argv])
                if maintainer_tool(name, argv):
                    errors.append(ManifestError(
                        ErrorKind.MAINTAINER_TOOL_IN_WORKFLOW, wf.fname, path,
                        f"runs `{shown}`, a maintainer-only invocation; refused",
                    ).render())
                elif name not in table:
                    errors.append(ManifestError(
                        ErrorKind.TOOL_UNLISTED, wf.fname, path,
                        f"runs `{shown}`, a tool `TOOL_INVOCATIONS` does not list; refused",
                    ).render())
                elif argv not in table[name]:
                    errors.append(ManifestError(
                        ErrorKind.TOOL_ARGV_UNLISTED, wf.fname, path,
                        f"runs `{shown}`, an argv `TOOL_INVOCATIONS` does not list for {name} "
                        f"({sorted(' '.join(a) or '<none>' for a in table[name])}); refused",
                    ).render())
                else:
                    seen.add((name, argv))
    if not stale:
        return
    for name, argvs in sorted(table.items()):
        for argv in sorted(argvs):
            if (name, argv) not in seen:
                errors.append(ManifestError(
                    ErrorKind.TOOL_ROW_STALE, MANIFEST_NAME.replace("check-manifest.yml", "verify-manifest.py"),
                    f"TOOL_INVOCATIONS[{name!r}]",
                    f"lists `{' '.join(argv) or '<no argv>'}`, which no workflow step runs; remove the row",
                ).render())


# A full-tier test that forgot the merge queue: `!= 'pull_request'` (either
# operand order) not followed by the matching `merge_group` exclusion. A
# spelling-bound lint: another spelling of the same test only costs the queue
# the full tier, since the secret-free and read-only checks stand apart.
_BARE_PR_TIER = re.compile(
    r"(?:event_name\s*!=\s*['\"]pull_request['\"]|['\"]pull_request['\"]\s*!=\s*github\.event_name)"
    r"(?!\s*&&\s*github\.event_name\s*!=\s*['\"]merge_group['\"])"
)
_SECRETS_WORD = re.compile(r"\bsecrets\b", re.IGNORECASE)
# Secrets carrying repository-admin read scope: only a `schedule`-triggered
# workflow, which runs the default branch's tree, may name one.
SCHEDULE_ONLY_SECRETS = ("RULESET_READ_TOKEN",)
_SCHEDULE_ONLY_SECRET = re.compile(r"\b(?:" + "|".join(SCHEDULE_ONLY_SECRETS) + r")\b", re.IGNORECASE)
# The one `(workflow file, job id)` that may declare a job `environment:`
# holding a schedule-only secret, and the literal environment it declares.
# GitHub hands that environment's secrets only to runs of the refs its
# deployment-branch policy admits (`main`); this pairing is defence in depth.
ADMIN_ENVIRONMENT_JOBS: dict[tuple[str, str], str] = {
    ("ruleset-admin-read.yml", "ruleset-admin-read"): check_required_set.ADMIN_READ_ENVIRONMENT,
}
_ADMIN_ENVIRONMENTS = frozenset(e.casefold() for e in ADMIN_ENVIRONMENT_JOBS.values())
_PR_ONLY = "github.event_name == 'pull_request'"


def _mentions(node: object, pattern: re.Pattern[str]) -> bool:
    """True when any key or string scalar of the parsed document matches
    `pattern`. Complements a raw-text scan: a double-quoted scalar can spell a
    word through `\\x`/`\\u` escapes that only the parser decodes."""
    if isinstance(node, dict):
        return any(_mentions(k, pattern) or _mentions(v, pattern) for k, v in node.items())
    if isinstance(node, list):
        return any(_mentions(e, pattern) for e in node)
    return isinstance(node, str) and pattern.search(node) is not None


def _mentions_secrets(node: object) -> bool:
    return _mentions(node, _SECRETS_WORD)


# A secret name GitHub admits: the one shape a `secrets` access may name.
_SECRET_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _secret_access_refusal(e: gha_expr.Expr) -> str | None:
    """Why an expression reads `secrets` other than by one literal name, or
    None. Admitted: `secrets.NAME` and `secrets['NAME']`. A bare `secrets`
    (`toJSON(secrets)`), `secrets.*`, a computed index, and a deeper path
    each could reach a secret no name scan sees."""
    for node in gha_expr.walk(e):
        if not isinstance(node, gha_expr.ContextRef) or node.ctx.casefold() != "secrets":
            continue
        if len(node.path) != 1:
            return "the whole `secrets` context" if not node.path else "a path deeper than one secret name"
        (seg,) = node.path
        if isinstance(seg, gha_expr.Prop) and _SECRET_NAME.fullmatch(seg.name):
            continue
        if (
            isinstance(seg, gha_expr.Index)
            and isinstance(seg.expr, gha_expr.Literal)
            and seg.expr.is_string
            and isinstance(seg.expr.value, str)
            and _SECRET_NAME.fullmatch(seg.expr.value)
        ):
            continue
        return "a secret whose name is not one literal"
    return None


def _check_secret_access(fname: str, node: object, errors: list[str], *, key: object = None) -> None:
    """Check 8's shape allowlist: every `secrets` access in any key or string
    scalar of a workflow names one literal secret, a `secrets:` block is a
    mapping (never `inherit`, which forwards every secret), and text outside
    the expression grammar never mentions `secrets`."""
    if isinstance(node, dict):
        for k, v in node.items():
            _check_secret_access(fname, k, errors)
            if str(k) == "secrets" and not isinstance(v, dict):
                errors.append(
                    f"{fname}: `secrets: {v!r}` forwards secrets no name scan sees — pass each one "
                    "by name in a mapping; refused"
                )
            _check_secret_access(fname, v, errors, key=k)
        return
    if isinstance(node, list):
        for item in node:
            _check_secret_access(fname, item, errors)
        return
    if not isinstance(node, str):
        return
    parsed = _parsed_expressions(node, bare_expression=key == "if")
    if isinstance(parsed, gha_expr.Refusal):
        if _SECRETS_WORD.search(node):
            errors.append(
                f"{fname}: {node!r} names `secrets` in text outside the expression grammar "
                f"({parsed.why}); refused"
            )
        return
    for e, (lo, hi) in zip(parsed.exprs, parsed.spans):
        why = _secret_access_refusal(e)
        if why is not None:
            errors.append(
                f"{fname}: {node[lo:hi]!r} reads {why}; only `secrets.NAME` or "
                "`secrets['NAME']` is admitted; refused"
            )


def _check_admin_environments(fname: str, doc: dict, errors: list[str]) -> None:
    """Check 8's environment half: a schedule-only secret is named only inside
    an `ADMIN_ENVIRONMENT_JOBS` job, which declares exactly its literal
    environment; no other job declares an admin environment, nor an
    environment whose name is computed at run time."""
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    outside = {k: v for k, v in doc.items() if k != "jobs"}
    if _mentions(outside, _SCHEDULE_ONLY_SECRET):
        errors.append(f"{fname}: names a schedule-only secret outside a job; only its keyed job may")
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        keyed = ADMIN_ENVIRONMENT_JOBS.get((fname, str(jid)))
        where = f"{fname}: job {str(jid)!r}"
        if keyed is not None:
            if job.get("environment") != keyed:
                errors.append(f"{where} must declare `environment: {keyed}`, a literal name")
            continue
        if _mentions(job, _SCHEDULE_ONLY_SECRET):
            errors.append(
                f"{where} names a schedule-only secret but is not its keyed job "
                f"(ADMIN_ENVIRONMENT_JOBS); refused"
            )
        if "environment" not in job:
            continue
        env = job["environment"]
        name = env.get("name") if isinstance(env, dict) else env
        if not isinstance(name, str) or "${{" in name:
            errors.append(
                f"{where} declares environment {env!r}, whose name is not a literal string — "
                "it could name an admin environment at run time; refused"
            )
        elif name.strip().casefold() in _ADMIN_ENVIRONMENTS:
            errors.append(
                f"{where} declares the admin environment {name!r}; only its keyed job "
                "(ADMIN_ENVIRONMENT_JOBS) may; refused"
            )


def _top_level_conjuncts(cond: str) -> list[str] | None:
    """Split an `if:` expression on `&&` at parenthesis depth 0, outside string
    literals; whitespace-normalised conjuncts. None when the expression has a
    `||` anywhere, unbalanced parentheses, an unterminated string, or a
    `${{ }}` that does not wrap the whole condition (GitHub then evaluates the
    mix as a `format()` string, which is always truthy), since none of those
    can be proven to require its conjuncts."""
    expr = cond.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]
    if "${{" in expr or "}}" in expr:
        return None
    parts: list[str] = []
    depth = 0
    quote = False
    start = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if quote:
            if c == "'":
                if expr[i + 1 : i + 2] == "'":
                    i += 1
                else:
                    quote = False
        elif c == "'":
            quote = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif expr.startswith("||", i):
            return None
        elif expr.startswith("&&", i) and depth == 0:
            parts.append(expr[start:i])
            start = i + 2
            i += 1
        i += 1
    if quote or depth != 0:
        return None
    parts.append(expr[start:])
    return [" ".join(p.split()) for p in parts]


def _triggers(doc: dict) -> set[str] | None:
    """The workflow's event names, or None when `on:` has no recognised shape.
    PyYAML 1.1 reads the bare key `on` as boolean True."""
    on = doc.get(True, doc.get("on"))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list) and all(isinstance(e, str) for e in on):
        return set(on)
    if isinstance(on, dict):
        return {str(k) for k in on}
    return None


def check_merge_queue(wfs: WorkflowSet, gate_producers: set[str], errors: list[str]) -> None:
    """Check 8 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    seen = {os.path.basename(p) for p in _workflow_files(wfs.root)}
    for wf in wfs.workflows:
        fname, doc, text = wf.fname, wf.doc, wf.text
        triggers = _triggers(doc)
        if triggers is None:
            errors.append(f"{fname}: `on:` is not a string, list of strings, or mapping")
            continue
        if (_SCHEDULE_ONLY_SECRET.search(text) or _mentions(doc, _SCHEDULE_ONLY_SECRET)) and triggers != {"schedule"}:
            errors.append(
                f"{fname}: names a schedule-only secret ({', '.join(SCHEDULE_ONLY_SECRETS)}) but "
                f"triggers on {sorted(triggers)} — only a `schedule`-only workflow may carry it"
            )
        _check_admin_environments(fname, doc, errors)
        _check_secret_access(fname, doc, errors)
        if fname in gate_producers:
            # A `pull_request_target` producer reports the PR-side context from
            # the base workflow; check 12 holds it to running no head code.
            if not triggers & {"pull_request", "pull_request_target"}:
                errors.append(
                    f"{fname} produces a required `gate` context but does not trigger "
                    "on `pull_request` (or `pull_request_target`) — no PR would report it"
                )
            if "merge_group" not in triggers:
                errors.append(
                    f"{fname} produces a required `gate` context but does not trigger "
                    "on `merge_group` — the merge queue would wait forever on it"
                )
        if "merge_group" not in triggers:
            continue
        if "pull_request_target" in triggers and not head_free(doc, text):
            errors.append(
                f"{fname}: a merge_group workflow may also trigger on "
                "`pull_request_target` only when it runs no head code (check 12)"
            )
        if _SECRETS_WORD.search(text) or _mentions_secrets(doc):
            errors.append(
                f"{fname}: a merge_group workflow must be secret-free — a merge-group "
                "run carries the base repository's secrets"
            )
        if "permissions" not in doc:
            errors.append(f"{fname}: a merge_group workflow must declare top-level `permissions:`")
        elif _grants_write(doc["permissions"]):
            errors.append(
                f"{fname}: a merge_group workflow's top-level `permissions:` must be "
                f"read-only, got {doc['permissions']!r}"
            )
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if "permissions" not in job or not _grants_write(job["permissions"]):
                continue
            if is_test_watcher(fname, wj):
                continue
            conjuncts = _top_level_conjuncts(str(job.get("if", "")))
            if conjuncts is None or _PR_ONLY not in conjuncts:
                errors.append(
                    f"{fname}: job {str(jid)!r} holds a write scope in a merge_group "
                    "workflow; its `if:` must be a conjunction requiring "
                    "`github.event_name == 'pull_request'` at the top level (or be a "
                    f"generated test watcher whose `if:` is exactly {TEST_WATCHER_IF!r})"
                )
        # The canonical phase outputs are pinned by check 11; they exclude the
        # merge queue from no phase by accident.
        scan = text
        for value in PHASE_OUTPUTS.values():
            scan = scan.replace(value, "")
        for m in _BARE_PR_TIER.finditer(scan):
            line = scan.count("\n", 0, m.start()) + 1
            errors.append(
                f"{fname}:{line}: `github.event_name != 'pull_request'` without "
                "`&& github.event_name != 'merge_group'` — a merge-group run would "
                "take the full tier"
            )
    for fname in sorted(gate_producers - seen):
        errors.append(f"gate producer {fname!r} has no workflow file (check 8)")


_RELEASE_ONLY_OUTPUT = "release_only"
_RELEASE_ONLY_RUN = re.compile(r"needs\.[A-Za-z0-9_-]+\.outputs\.release_only == 'true'")


def _top_level_disjuncts(cond: str) -> list[str] | None:
    """Split an `if:` expression on `||` at parenthesis depth 0, outside string
    literals; whitespace-normalised disjuncts. None on unbalanced parentheses,
    an unterminated string, or a `${{ }}` that does not wrap the whole
    condition (see `_top_level_conjuncts`)."""
    expr = cond.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]
    if "${{" in expr or "}}" in expr:
        return None
    parts: list[str] = []
    depth = 0
    quote = False
    start = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if quote:
            if c == "'":
                if expr[i + 1 : i + 2] == "'":
                    i += 1
                else:
                    quote = False
        elif c == "'":
            quote = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif expr.startswith("||", i) and depth == 0:
            parts.append(expr[start:i])
            start = i + 2
            i += 1
        i += 1
    if quote or depth != 0:
        return None
    parts.append(expr[start:])
    return [" ".join(p.split()) for p in parts]


def _release_only_mention(doc: dict) -> re.Pattern[str]:
    """Case-insensitive whole-word match of `release_only` and of every job
    output that re-exports it, directly or through another such output."""
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    names = {_RELEASE_ONLY_OUTPUT}
    while True:
        pattern = re.compile(
            r"\b(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")\b", re.IGNORECASE
        )
        found = {
            str(key).lower()
            for job in jobs.values()
            if isinstance(job, dict) and isinstance(job.get("outputs"), dict)
            for key, value in job["outputs"].items()
            if pattern.search(str(value))
        }
        if found <= names:
            return pattern
        names |= found


def check_release_only_skips(wfs: WorkflowSet, gate_contexts: set[str], errors: list[str]) -> None:
    """Check 9 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    for wf in wfs.workflows:
        fname = wf.fname
        mention = _release_only_mention(wf.doc)
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if not gate_contexts.intersection(wj.contexts):
                continue
            cond = str(job.get("if", ""))
            steps = job.get("steps")
            all_conditional = (
                isinstance(steps, list)
                and bool(steps)
                and all(isinstance(st, dict) and "if" in st for st in steps)
            )
            if not mention.search(cond) and not all_conditional:
                continue
            loc = f"{fname}: gate producer job {str(jid)!r}"
            disjuncts = _top_level_disjuncts(cond)
            runs = [d for d in disjuncts or () if _RELEASE_ONLY_RUN.fullmatch(d)]
            others = [d for d in disjuncts or () if mention.search(d) and d not in runs]
            if not mention.search(cond):
                errors.append(
                    f"{loc}: every step carries an `if:`, so all of them can skip and the "
                    "job reports a pass without executing anything; give it an "
                    "unconditional step or the release-only trivial-pass shape (check 9)"
                )
                continue
            if disjuncts is None or len(runs) != 1 or others:
                errors.append(
                    f"{loc}: job-level `if:` may name `release_only` only as one top-level "
                    "`|| needs.<job>.outputs.release_only == 'true'` disjunct — a skipped "
                    "required job reports a pass without executing anything (check 9)"
                )
                continue
            first = steps[0] if isinstance(steps, list) and steps else None
            if not (
                isinstance(first, dict)
                and " ".join(str(first.get("if", "")).split()) == runs[0]
                and isinstance(first.get("run"), str)
                and first["run"].strip()
            ):
                errors.append(
                    f"{loc}: runs on a release-only diff but its first step is not the "
                    f"trivial-pass `run:` step gated `if: {runs[0]}` — a job whose steps "
                    "all skip reports a pass without executing anything (check 9)"
                )


def _downloads_archive(job: dict) -> bool:
    for st in job.get("steps") or []:
        if not isinstance(st, dict):
            continue
        uses = st.get("uses")
        with_ = st.get("with")
        if (
            uses_action(uses, "actions/download-artifact")
            and isinstance(with_, dict)
            and with_.get("name") == HEAVY_SHARD_ARTIFACT
        ):
            return True
    return False


def check_fast_gate_first(wfs: WorkflowSet, gate_contexts: set[str], errors: list[str]) -> None:
    """Check 10 (see the module docstring). Refuses, never skips, a shape it
    cannot read."""
    wf = wfs.get(FAST_GATE_WORKFLOW)
    if wf is None or not wf.jobs:
        errors.append(f"check 10: {FAST_GATE_WORKFLOW} is not a loaded workflow with a `jobs:` mapping")
        return
    typed = {j.job_id: j for j in wf.jobs}
    jobs = {jid: j.raw for jid, j in typed.items()}

    for gate in FAST_GATES:
        job = jobs.get(gate)
        if job is None:
            errors.append(f"check 10: fast gate {gate!r} is not a job of {FAST_GATE_WORKFLOW}")
            continue
        if "strategy" in job:
            errors.append(f"check 10: fast gate {gate!r} has a `strategy:`; it must be one unexpanded job")
        ctx = job.get("name", gate)
        if ctx not in gate_contexts:
            errors.append(f"check 10: fast gate {gate!r} (context {ctx!r}) is not a manifest `gate`")
        needs = typed[gate].needs
        if not set(needs) <= FAST_GATE_NEEDS_ALLOWED:
            errors.append(
                f"check 10: fast gate {gate!r} needs {sorted(set(needs) - FAST_GATE_NEEDS_ALLOWED)}; "
                f"a fast gate may need only {sorted(FAST_GATE_NEEDS_ALLOWED)}"
            )

    heavy = sorted(
        str(jid)
        for jid, job in jobs.items()
        if isinstance(job.get("strategy"), dict)
        and "matrix" in job["strategy"]
        and _downloads_archive(job)
    )
    for anchor in HEAVY_SHARD_ANCHORS:
        if anchor not in heavy:
            errors.append(
                f"check 10: {anchor!r} is not a matrix job of {FAST_GATE_WORKFLOW} that downloads "
                f"{HEAVY_SHARD_ARTIFACT!r}; the heavy-shard derivation no longer finds it"
            )
    for jid in heavy:
        job = jobs[jid]
        missing = [g for g in FAST_GATES if g not in typed[jid].needs]
        if missing:
            errors.append(
                f"check 10: heavy shard job {jid!r} does not `needs:` fast gate(s) {missing}; "
                "a fast red would still launch it"
            )
        cond = job.get("if")
        if cond is not None and (not isinstance(cond, str) or _STATUS_FN.search(cond)):
            errors.append(
                f"check 10: heavy shard job {jid!r} `if:` calls a status function "
                "(always/failure/cancelled) or is not a string; it would start behind a red need"
            )


# CI phases (CONTRIBUTING.md "CI phases"): the events each phase
# EXCLUDES. Every other trigger (including `workflow_dispatch` and `schedule`)
# runs every phase. The SSOT for the `changes` phase outputs and for the
# composite verdict's own event membership (pinned in tests).
PHASE_EXCLUDES: dict[str, tuple[str, ...]] = {
    "cheap": ("push",),
    "tests": ("pull_request", "push"),
    "post_merge": ("pull_request", "merge_group"),
}
# Phases whose required contexts go green only through a phase verdict.
VERDICT_PHASES = ("tests", "post_merge")


def _phase_output(phase: str) -> str:
    excluded = " && ".join(f"github.event_name != '{e}'" for e in PHASE_EXCLUDES[phase])
    return "${{ " + excluded + " }}"


PHASE_OUTPUTS: dict[str, str] = {p: _phase_output(p) for p in PHASE_EXCLUDES}
PHASE_VERDICT_ACTION = "./.github/actions/phase-verdict"
PHASE_VERDICT_CHECKOUT_WITH = {"persist-credentials": False, "sparse-checkout": ".github/actions/phase-verdict"}
_CHECKOUT_PIN = re.compile(r"actions/checkout@[0-9a-f]{40}")
_PHASE_MARKER = re.compile(r"needs\.changes\.outputs\.(cheap|tests|post_merge) == 'true'")
_SCOPE_MARKER = re.compile(r"needs\.changes\.outputs\.([a-z_]+) == 'true'")
_RELEASE_ONLY_DISJUNCT = "needs.changes.outputs.release_only == 'true'"
_EVENT_NAME = re.compile(r"event_name", re.IGNORECASE)
_AGGREGATOR_KEYS = frozenset({"name", "runs-on", "needs", "if", "steps", "timeout-minutes"})
_EVENTS = frozenset({"pull_request", "merge_group", "push", "schedule", "workflow_dispatch"})
# A PR-only job (`_PR_ONLY` conjunct): the cheap phase's narrowest member.
_PR_PHASE = "pull_request_only"
# A generated test watcher (`is_test_watcher`): runs on merge-group runs only.
_MERGE_GROUP_PHASE = "merge_group_only"


def _phase_events(phase: str | None) -> frozenset[str]:
    """The events a job of `phase` may run on; None is unconditional."""
    if phase is None:
        return _EVENTS
    if phase == _PR_PHASE:
        return frozenset({"pull_request"})
    if phase == _MERGE_GROUP_PHASE:
        return frozenset({"merge_group"})
    return _EVENTS - frozenset(PHASE_EXCLUDES[phase])


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        inner = expr[1:-1]
        if _top_level_conjuncts(inner) is None and _top_level_disjuncts(inner) is None:
            break
        depth = 0
        balanced = True
        for c in inner:
            depth += c == "("
            depth -= c == ")"
            if depth < 0:
                balanced = False
                break
        if not balanced or depth != 0:
            break
        expr = inner.strip()
    return expr


def _job_phase(where: str, wj: WorkflowJob, errors: list[str]) -> tuple[bool, str | None]:
    """(ok, phase) of a routed work job: phase None means unconditional.
    Refuses an `if:` naming the event or carrying no single phase marker."""
    needs = wj.needs
    cond = wj.raw.get("if")
    if cond is None:
        if needs:
            errors.append(f"check 11: {where} has `needs:` but no phase `if:`; a job runs in exactly one phase")
            return False, None
        return True, None
    if not isinstance(cond, str):
        errors.append(f"check 11: {where} `if:` is not a string")
        return False, None
    disjuncts = _top_level_disjuncts(cond)
    if disjuncts is None or not 1 <= len(disjuncts) <= 2:
        errors.append(f"check 11: {where} `if:` is not one phase conjunction (plus at most the release-only disjunct)")
        return False, None
    main = _top_level_conjuncts(_strip_outer_parens(disjuncts[0]))
    if main is None:
        errors.append(f"check 11: {where} `if:` main disjunct is not a plain conjunction")
        return False, None
    phases: list[str] = []
    for c in main:
        m = _PHASE_MARKER.fullmatch(c)
        if m:
            phases.append(m.group(1))
        elif c == _PR_ONLY:
            phases.append(_PR_PHASE)
        elif _EVENT_NAME.search(c) or re.search(r"outputs\.(cheap|tests|post_merge|merge_group)\b", c):
            errors.append(f"check 11: {where} `if:` conjunct {c!r} routes by event outside the phase markers")
            return False, None
    if len(phases) != 1:
        errors.append(f"check 11: {where} `if:` carries {len(phases)} phase markers; exactly one is required")
        return False, None
    phase = phases[0]
    if len(disjuncts) == 2:
        if _strip_outer_parens(disjuncts[1]) != _RELEASE_ONLY_DISJUNCT or phase != "cheap":
            errors.append(
                f"check 11: {where} `if:` second disjunct must be exactly {_RELEASE_ONLY_DISJUNCT!r} "
                "on a cheap job"
            )
            return False, None
    if phase != _PR_PHASE and "changes" not in needs:
        errors.append(f"check 11: {where} reads a `changes` phase output but does not need `changes`")
        return False, None
    if _EVENT_NAME.search(cond) and phase != _PR_PHASE:
        errors.append(f"check 11: {where} `if:` names the event; route through the `changes` phase outputs")
        return False, None
    return True, phase


def _check_aggregator(where: str, wf: Workflow, wj: WorkflowJob, errors: list[str]) -> None:
    job = wj.raw
    extra = set(job) - _AGGREGATOR_KEYS
    if extra:
        errors.append(f"check 11: {where} (phase verdict) carries {sorted(extra)}; only {sorted(_AGGREGATOR_KEYS)} are admitted")
    if job.get("if") != "always()":
        errors.append(f"check 11: {where} (phase verdict) `if:` must be exactly `always()`, so no need's state skips it")
    needs = wj.needs
    if len(needs) < 2 or needs[0] != "changes":
        errors.append(f"check 11: {where} (phase verdict) `needs:` must list `changes` first, then each aggregated job once")
        return
    steps = job.get("steps")
    if not isinstance(steps, list) or len(steps) < 2 or not all(isinstance(s, dict) for s in steps):
        errors.append(f"check 11: {where} (phase verdict) must open with the checkout and verdict steps")
        return
    checkout, verdict = steps[0], steps[1]
    for i, st in enumerate(steps[2:], start=3):
        if "continue-on-error" in st:
            errors.append(f"check 11: {where} (phase verdict) step {i} carries `continue-on-error:`; a later step may only add a refusal")
    if (
        set(checkout) != {"uses", "with"}
        or not isinstance(checkout.get("uses"), str)
        or not _CHECKOUT_PIN.fullmatch(checkout["uses"])
        or checkout.get("with") != PHASE_VERDICT_CHECKOUT_WITH
    ):
        errors.append(f"check 11: {where} (phase verdict) step 1 must be the pinned sparse checkout of the verdict action")
    if set(verdict) - {"name"} != {"uses", "with"} or verdict.get("uses") != PHASE_VERDICT_ACTION:
        errors.append(f"check 11: {where} (phase verdict) step 2 must be `uses: {PHASE_VERDICT_ACTION}` with no `if:`/`continue-on-error:`/`env:`")
        return
    w = verdict.get("with")
    if not isinstance(w, dict) or set(w) - {"scopes"} != {"results", "phase", "tier", "scope"}:
        errors.append(f"check 11: {where} (phase verdict) `with:` must set exactly results, phase, tier, scope (and scopes)")
        return
    want = " ".join(f"{n}=${{{{ needs.{n}.result }}}}" for n in needs)
    if w["results"] != want:
        errors.append(f"check 11: {where} (phase verdict) `results` must be {want!r}, one pair per need in order")
    phase = w["phase"]
    if phase not in VERDICT_PHASES:
        errors.append(f"check 11: {where} (phase verdict) `phase` must be one of {list(VERDICT_PHASES)}")
        return
    if w["tier"] != f"${{{{ needs.changes.outputs.{phase} }}}}":
        errors.append(f"check 11: {where} (phase verdict) `tier` must be the `changes` output for {phase!r}")
    m = re.fullmatch(r"\$\{\{ needs\.changes\.outputs\.([a-z_]+) \}\}", str(w["scope"]))
    if not m or m.group(1) in PHASE_EXCLUDES or m.group(1) == "release_only":
        errors.append(f"check 11: {where} (phase verdict) `scope` must be one `changes` scope output")
        return
    scope = m.group(1)
    run_if = f"needs.changes.outputs.{phase} == 'true' && needs.changes.outputs.{scope} == 'true'"
    changes = wf.job(CLASSIFIER_JOB)
    outputs = changes.raw.get("outputs") if changes is not None else None
    declared = frozenset(str(k) for k in outputs) if isinstance(outputs, dict) else frozenset()
    narrowed: list[tuple[str, str]] = []
    for n in needs[1:]:
        dep = wf.job(n)
        if dep is None:
            continue
        own = _aggregated_scope(dep.raw.get("if"), phase)
        if own is None or own in PHASE_EXCLUDES or own == _RELEASE_ONLY_OUTPUT or own not in declared:
            errors.append(
                f"check 11: {where} (phase verdict) aggregates {n!r}, whose `if:` must be exactly "
                f"{run_if!r} (or name another declared `changes` scope output in `scopes`) so the "
                "verdict's tier and scope are the job's own"
            )
        elif own != scope:
            narrowed.append((n, own))
    want_scopes = " ".join(f"{n}=${{{{ needs.changes.outputs.{s} }}}}" for n, s in narrowed)
    if narrowed and w.get("scopes") != want_scopes:
        errors.append(
            f"check 11: {where} (phase verdict) `scopes` must be {want_scopes!r}: one pair per aggregated "
            "job keyed on another scope than `scope`, in `needs:` order, so the verdict reads each job's own scope"
        )
    elif not narrowed and "scopes" in w:
        errors.append(f"check 11: {where} (phase verdict) sets `scopes` but every aggregated job keys on `scope`; drop it")


def _aggregated_scope(cond: object, phase: str) -> str | None:
    """`<scope>` of an aggregated job's `if:` exactly
    `needs.changes.outputs.<phase> == 'true' && needs.changes.outputs.<scope> == 'true'`, else None."""
    if not isinstance(cond, str):
        return None
    m = re.fullmatch(
        rf"needs\.changes\.outputs\.{re.escape(phase)} == 'true' && needs\.changes\.outputs\.([a-z_]+) == 'true'",
        cond,
    )
    return m.group(1) if m else None


def check_phase_routing(wfs: WorkflowSet, gate_contexts: set[str], errors: list[str]) -> None:
    """Check 11 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    for wf in wfs.workflows:
        fname = wf.fname
        triggers = _triggers(wf.doc)
        if triggers is None or "merge_group" not in triggers or not wf.jobs:
            continue
        changes_job = wf.job("changes")
        if changes_job is None:
            continue
        changes = changes_job.raw
        if "if" in changes or "needs" in changes:
            errors.append(f"check 11: {fname}: `changes` must run on every event (no `if:`/`needs:`)")
        outputs = changes.get("outputs")
        for phase, value in PHASE_OUTPUTS.items():
            got = outputs.get(phase) if isinstance(outputs, dict) else None
            if got != value:
                errors.append(f"check 11: {fname}: `changes` output {phase!r} must be exactly {value!r}, got {got!r}")
        phases: dict[str, str | None] = {"changes": None}
        aggregators: list[str] = []
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if jid == "changes":
                continue
            where = f"{fname}: job {jid!r}"
            if any(isinstance(s, dict) and s.get("uses") == PHASE_VERDICT_ACTION for s in job.get("steps") or []):
                aggregators.append(jid)
                _check_aggregator(where, wf, wj, errors)
                continue
            if is_test_watcher(fname, wj):
                phases[jid] = _MERGE_GROUP_PHASE
                continue
            ok, phase = _job_phase(where, wj, errors)
            if not ok:
                continue
            phases[jid] = phase
            ctx = job.get("name", jid)
            if phase in VERDICT_PHASES and ctx in gate_contexts:
                errors.append(
                    f"check 11: {where} reports required context {ctx!r} from the {phase} phase; a skipped "
                    "check reads as passing, so it must report through a phase verdict"
                )
        # Direct aggregation only: a work job's `if:` may admit `always()`, so a
        # job reached through another work job's `needs` is not proven to gate.
        required = {
            n
            for a in aggregators
            if str(wf.job(a).raw.get("name", a)) in gate_contexts
            for n in wf.job(a).needs
            if n != "changes"
        }
        for jid, phase in phases.items():
            if phase == "tests" and jid not in required:
                errors.append(
                    f"check 11: {fname}: tests-phase job {jid!r} is aggregated by no required phase verdict; "
                    "its red never reaches the merge decision"
                )
        for jid, phase in phases.items():
            needs = wf.job(jid).needs
            own = _phase_events(phase)
            for n in needs:
                if n in aggregators:
                    errors.append(f"check 11: {fname}: job {jid!r} needs phase verdict {n!r}; need its work jobs")
                    continue
                if n not in phases:
                    continue
                if not own <= _phase_events(phases[n]):
                    errors.append(
                        f"check 11: {fname}: job {jid!r} ({phase or 'unconditional'}) needs {n!r} "
                        f"({phases[n] or 'unconditional'}), which does not run on every event it does"
                    )


# The ONLY expression a `pull_request_target` workflow may interpolate: the
# job's own read-only token. Every other `${{ }}` is refused, so no
# PR-controlled value (title, branch name, head commit) is spliced anywhere.
_PRT_ALLOWED_EXPRESSIONS = frozenset({"github.token"})


def _prt_disallowed_expressions(text: str) -> list[str]:
    """The `${{ }}` bodies in `text` that are not an admitted context
    reference, whitespace-normalised. Bodies are parsed by `gha_expr` and
    compared as context paths without case, as the Actions evaluator resolves
    them; a text whose expressions fall outside the grammar is refused whole."""
    parsed = gha_expr.parse_template(text)
    if isinstance(parsed, gha_expr.Refusal):
        return [f"an expression outside the grammar ({parsed.why})"]
    bad = []
    for e, (start, end) in zip(parsed.exprs, parsed.spans):
        if not (
            isinstance(e, gha_expr.ContextRef)
            and all(isinstance(seg, gha_expr.Prop) for seg in e.path)
            and ".".join([e.ctx, *(seg.name for seg in e.path)]).casefold() in _PRT_ALLOWED_EXPRESSIONS
        ):
            bad.append(" ".join(text[start + 3 : end - 2].split()))
    return bad
# Every spelling of the PR head a workflow could name: `head` covers
# `github.head_ref`, `$GITHUB_HEAD_REF`, the event's `pull_request.head.*`, and
# a `jq` path into it; the test-merge commit and `refs/pull/` refs carry head
# code too. A pull_request_target workflow has no reason to name any of them.
_PRT_HEAD_WORD = re.compile(r"head|merge_commit_sha|refs/pull/", re.IGNORECASE)
# A pull_request_target workflow has no working tree and needs no `git`; its
# only `gh` use is the REST API.
_PRT_GIT_WORD = re.compile(r"\bgit\b", re.IGNORECASE)
_PRT_GH_NON_API = re.compile(r"\bgh\s+(?!api\b)\S", re.IGNORECASE)
# Paths the trust-root machinery itself lives at: each must be a trust root,
# or an outside PR could rewrite the check that guards the others.
TRUST_ROOT_MACHINERY = (
    ".github/CODEOWNERS",
    ".github/ci/trust_roots.py",
    ".github/ci/verify-manifest.py",
    ".github/workflows/trust-root-diff.yml",
)
# GitHub reads the first CODEOWNERS of `.github/`, the root, `docs/`; only the
# first location is the SSOT, so a file at the others is refused as a
# misleading second list.
_STRAY_CODEOWNERS = ("CODEOWNERS", "docs/CODEOWNERS")
# A tracked file with one of these suffixes that a workflow or local action
# names is a script CI executes: editing it changes what a gate proves, so it
# must be a trust root wherever it lives.
_SCRIPT_SUFFIXES = (".sh", ".bash", ".py", ".js", ".mjs", ".cjs", ".ps1", ".pl", ".rb")


def _scalars(node: object):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _scalars(k)
            yield from _scalars(v)
    elif isinstance(node, list):
        for e in node:
            yield from _scalars(e)
    elif isinstance(node, str):
        yield node


def pull_request_target_violations(doc: dict, text: str) -> list[str]:
    """Check 12a's refusals for one `pull_request_target` workflow (see the
    module docstring); empty when it provably runs no head code."""
    out: list[str] = []
    scalars = list(_scalars(doc))
    texts = [text, *scalars, *_quote_removed(scalars)]
    if any(_SECRETS_WORD.search(t) for t in texts):
        out.append("names `secrets` — the base repository's secrets would sit next to untrusted input")
    if any(_PRT_HEAD_WORD.search(t) for t in texts):
        out.append("names the PR head (`head`, `merge_commit_sha`, or `refs/pull/`)")
    if any(_PRT_GIT_WORD.search(t) for t in texts):
        out.append("runs `git` — there is no working tree to need it, only head code to fetch")
    if any(_PRT_GH_NON_API.search(t) for t in texts):
        out.append("runs a `gh` subcommand other than `gh api`")
    bad_expr = sorted({b for t in texts for b in _prt_disallowed_expressions(t)})
    if bad_expr:
        out.append(
            f"interpolates {', '.join(repr(b) for b in bad_expr)} — only "
            f"{', '.join(sorted(_PRT_ALLOWED_EXPRESSIONS))} is admitted"
        )
    if "permissions" not in doc:
        out.append("declares no top-level `permissions:` (the default token may write)")
    elif _grants_write(doc["permissions"]):
        out.append(f"top-level `permissions:` must be read-only, got {doc['permissions']!r}")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        out.append("`jobs:` is not a non-empty mapping")
        return out
    for jid, job in jobs.items():
        loc = f"job {str(jid)!r}"
        if not isinstance(job, dict):
            out.append(f"{loc} is not a mapping")
            continue
        if "uses" in job:
            out.append(f"{loc} calls a reusable workflow — its steps are not auditable here")
        if "permissions" in job and _grants_write(job["permissions"]):
            out.append(f"{loc} `permissions:` must be read-only, got {job['permissions']!r}")
        steps = job.get("steps", [])
        if not isinstance(steps, list):
            out.append(f"{loc} `steps:` is not a list")
            continue
        for i, st in enumerate(steps):
            if not isinstance(st, dict):
                out.append(f"{loc} step {i} is not a mapping")
            elif "uses" in st:
                out.append(
                    f"{loc} step {i} `uses: {st['uses']}` — no action runs under "
                    "pull_request_target (a checkout, local, or third-party action "
                    "can fetch and run head code)"
                )
    return out


def _quote_removed(scalars: list[str]) -> list[str]:
    """Each scalar's shell commands (here-document bodies included) as their
    quote-removed words joined by one space, so `g""it` reads `git` and
    `"gh" pr` reads `gh pr` to the word rules of check 12a."""
    return [
        " ".join(cmd.words)
        for t in scalars
        for part in _shell_texts(t)
        for cmd in shell_lex.split_commands(part)
    ]


def head_free(doc: dict, text: str) -> bool:
    """Whether the workflow is one check 12a admits: it triggers on
    `pull_request_target` and `pull_request_target_violations` finds nothing.
    Such a workflow has no `uses:` at step or job level and runs no `git`, so
    its workspace never holds a checkout (`Workspace.NONE`). The one predicate
    check 7 (which then exempts its jobs from the ordering rule's step half
    and the write scan) and check 8 read."""
    triggers = _triggers(doc)
    return (
        triggers is not None
        and "pull_request_target" in triggers
        and not pull_request_target_violations(doc, text)
    )


def check_pull_request_target(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 12a (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    for wf in wfs.workflows:
        fname, doc, text = wf.fname, wf.doc, wf.text
        triggers = _triggers(doc)
        if triggers is None:
            # Fail closed: an `on:` this reader cannot enumerate may still
            # hold `pull_request_target`.
            if "pull_request_target" in text or any("pull_request_target" in t for t in _scalars(doc)):
                errors.append(
                    f"{fname}: `on:` has no recognised shape but names `pull_request_target`; "
                    "check 12 cannot prove it runs no head code"
                )
            continue
        if "pull_request_target" not in triggers:
            continue
        for v in pull_request_target_violations(doc, text):
            errors.append(f"{fname}: a pull_request_target workflow {v}")


# Push workflows whose group is deliberately one per workflow: each run acts
# on the branch head it reads at run time, so a newer push's run supersedes an
# older queued one without losing any commit's outcome.
LATEST_WINS_PUSH_GROUPS = {
    "release-please.yml": "recomputes the release PR from the head of main",
    "docs-pages.yml": "deploys the head of main to Pages",
}

# The `github` properties a concurrency key may read, as two distinct pushes
# to the same branch see them; any other context or property is refused.
_PUSH_CONTEXTS = tuple(
    {
        "event_name": "push",
        "ref": "refs/heads/main",
        "ref_name": "main",
        "head_ref": "",
        "base_ref": "",
        "repository": "o/r",
        "workflow": "w",
        "sha": sha,
        "run_id": run_id,
    }
    for sha, run_id in (("a" * 40, "1"), ("b" * 40, "2"))
)

# The `github` properties a concurrency key may read, as three merge-group
# runs see them: M1 and M1' share a queue ref (a re-entered PR's stale run and
# its replacement), M2 is another PR's entry. `head_ref` and `base_ref` are
# absent, so a key reading them is refused.
_MERGE_GROUP_QUEUE_REFS = tuple(f"refs/heads/gh-readonly-queue/main/pr-{n}-{c * 40}" for n, c in ((1, "a"), (2, "c")))
_MERGE_GROUP_CONTEXTS = tuple(
    {
        "event_name": "merge_group",
        "ref": ref,
        "ref_name": ref.removeprefix("refs/heads/"),
        "repository": "o/r",
        "workflow": "w",
        "sha": sha,
        "run_id": run_id,
    }
    for ref, sha, run_id in (
        (_MERGE_GROUP_QUEUE_REFS[0], "a" * 40, "1"),
        (_MERGE_GROUP_QUEUE_REFS[0], "b" * 40, "2"),
        (_MERGE_GROUP_QUEUE_REFS[1], "c" * 40, "3"),
    )
)


class _Unevaluable(Exception):
    pass


def _truthy(v: object) -> bool:
    return v not in (False, None, "")


def _as_text(v: object) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _eval_event(e: gha_expr.Expr, ctx: dict[str, str]) -> object:
    """Evaluate `e` under one event context: literals, the `github` properties
    of `ctx`, `==`/`!=` on same-typed operands (strings compared
    without case), `&&`/`||` with the Actions value semantics, and `!`.
    Anything else raises `_Unevaluable`."""
    if isinstance(e, gha_expr.Literal):
        if not e.is_string and isinstance(e.value, str):
            raise _Unevaluable("uses a number literal, whose coercion this check does not evaluate")
        return e.value
    if isinstance(e, gha_expr.ContextRef):
        if (
            e.ctx.casefold() != "github"
            or len(e.path) != 1
            or not isinstance(e.path[0], gha_expr.Prop)
            or e.path[0].name.casefold() not in ctx
        ):
            raise _Unevaluable(f"reads a context this check cannot resolve for a {ctx['event_name']} run")
        return ctx[e.path[0].name.casefold()]
    if isinstance(e, gha_expr.Unary) and e.op == "!":
        return not _truthy(_eval_event(e.operand, ctx))
    if isinstance(e, gha_expr.Binary) and e.op in ("&&", "||"):
        left = _eval_event(e.left, ctx)
        if _truthy(left) == (e.op == "||"):
            return left
        return _eval_event(e.right, ctx)
    if isinstance(e, gha_expr.Binary) and e.op in ("==", "!="):
        left, right = _eval_event(e.left, ctx), _eval_event(e.right, ctx)
        if type(left) is not type(right):
            raise _Unevaluable("compares operands of different types")
        if isinstance(left, str) and isinstance(right, str):
            same = left.casefold() == right.casefold()
        else:
            same = left == right
        return same == (e.op == "==")
    raise _Unevaluable("uses an operator or function this check does not evaluate")


def _event_group(text: str, ctx: dict[str, str]) -> str:
    parsed = gha_expr.parse_template(text)
    if isinstance(parsed, gha_expr.Refusal):
        raise _Unevaluable(parsed.why)
    out: list[str] = []
    at = 0
    for e, (start, end) in zip(parsed.exprs, parsed.spans):
        out.append(text[at:start])
        out.append(_as_text(_eval_event(e, ctx)))
        at = end
    out.append(text[at:])
    return "".join(out)


def _event_cancels(value: object, ctx: dict[str, str]) -> bool:
    """Whether a `cancel-in-progress` value is truthy under `ctx`: absent is
    false, a YAML boolean is itself, a string must be exactly one `${{ }}`
    expression; any other shape raises `_Unevaluable`."""
    if value is None or isinstance(value, bool):
        return value is True
    if not isinstance(value, str):
        raise _Unevaluable("is neither a boolean nor an expression")
    parsed = gha_expr.parse_template(value)
    if isinstance(parsed, gha_expr.Refusal):
        raise _Unevaluable(parsed.why)
    if len(parsed.exprs) != 1 or parsed.spans[0] != (0, len(value)):
        raise _Unevaluable("is not exactly one `${{ }}` expression")
    return _truthy(_eval_event(parsed.exprs[0], ctx))


def _check_merge_group_site(fname: str, where: str, group: str, cancel: object, errors: list[str]) -> None:
    """Check 13 for one concurrency site of a merge_group-triggered workflow."""
    try:
        m1, m1_again, m2 = (_event_group(group, ctx) for ctx in _MERGE_GROUP_CONTEXTS)
    except _Unevaluable as why:
        errors.append(f"{fname}: {where} concurrency group {group!r} {why}; check 13 cannot prove merge-group runs never stall")
        return
    if m1 == m2:
        errors.append(
            f"{fname}: {where} concurrency group {group!r} is the same for merge-group runs of two queue refs — "
            "the whole merge queue runs one entry at a time; key merge-group groups by `github.ref` or `github.sha`"
        )
    if m1 != m1_again:
        return
    try:
        cancels = all(_event_cancels(cancel, ctx) for ctx in _MERGE_GROUP_CONTEXTS[:2])
    except _Unevaluable as why:
        errors.append(f"{fname}: {where} `cancel-in-progress` {cancel!r} {why}; check 13 cannot prove merge-group runs never stall")
        return
    if not cancels:
        errors.append(
            f"{fname}: {where} concurrency group {group!r} is the same for a re-queued merge-group run and its stale run "
            "and does not cancel in progress on merge_group — the new run waits behind the stale one; "
            "set `cancel-in-progress` true on merge_group or key the group by `github.sha`"
        )


def check_push_concurrency(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 13 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    seen: set[str] = set()
    for wf in wfs.workflows:
        fname, doc = wf.fname, wf.doc
        triggers = _triggers(doc)
        if triggers is None:
            errors.append(f"{fname}: `on:` has no recognised shape; check 13 cannot tell whether it runs on push or merge_group")
            continue
        on_push = "push" in triggers
        on_merge_group = "merge_group" in triggers
        if on_push:
            seen.add(fname)
        if not on_merge_group and (not on_push or fname in LATEST_WINS_PUSH_GROUPS):
            continue
        sites = [("workflow", doc.get("concurrency"))] + [
            (f"job {wj.job_id!r}", wj.raw.get("concurrency")) for wj in wf.jobs
        ]
        for where, conc in sites:
            if conc is None:
                continue
            group = conc.get("group") if isinstance(conc, dict) else conc
            if not isinstance(group, str):
                errors.append(f"{fname}: {where} `concurrency:` has no string `group`")
                continue
            if on_merge_group:
                cancel = conc.get("cancel-in-progress") if isinstance(conc, dict) else None
                _check_merge_group_site(fname, where, group, cancel, errors)
            if not on_push or fname in LATEST_WINS_PUSH_GROUPS:
                continue
            try:
                a, b = (_event_group(group, ctx) for ctx in _PUSH_CONTEXTS)
            except _Unevaluable as why:
                errors.append(f"{fname}: {where} concurrency group {group!r} {why}; check 13 cannot prove each push commit gets its own group")
                continue
            if a == b:
                errors.append(
                    f"{fname}: {where} concurrency group {group!r} is the same for two pushes to one branch — "
                    "a newer push replaces the older commit's queued run, so that commit never reports; "
                    "key push groups by `github.sha`"
                )
    for fname in sorted(set(LATEST_WINS_PUSH_GROUPS) - seen):
        errors.append(f"check 13: LATEST_WINS_PUSH_GROUPS names {fname}, which is not a push-triggered workflow")


_LOCK_PACKAGE = re.compile(r"^\[\[package\]\]\s*$", re.M)
_LOCK_FIELD = re.compile(r'^(name|source) = "([^"]*)"\s*$', re.M)


def _lock_path_packages(text: str) -> set[str] | str:
    """The path packages (no `source`) a `Cargo.lock` resolves, or why the
    text is refused as a lock."""
    blocks = _LOCK_PACKAGE.split(text)
    if len(blocks) < 2:
        return "declares no [[package]]"
    names: set[str] = set()
    for i, block in enumerate(blocks[1:], 1):
        body = block.split("\n[", 1)[0]
        fields: dict[str, list[str]] = {}
        for m in _LOCK_FIELD.finditer(body):
            fields.setdefault(m.group(1), []).append(m.group(2))
        name = fields.get("name", [])
        if len(name) != 1 or len(fields.get("source", [])) > 1:
            return f"[[package]] #{i} has no single name/source"
        if not fields.get("source"):
            names.add(name[0])
    return names


def _dependabot_doc(root: str) -> object:
    """`.github/dependabot.yml`, parsed: the one load checks 14 and 18 read.
    Raises `OSError`/`yaml.YAMLError` for the caller to refuse."""
    with open(os.path.join(root, "dependabot.yml"), encoding="utf-8") as f:
        return strict_yaml.safe_load(f)


def check_one_lock_per_graph(
    errors: list[str], root: str = REPO_ROOT, tracked: list[str] | None = None
) -> None:
    """Check 14 (see the module docstring). `tracked` defaults to the
    repository's `git ls-files`."""
    repo = os.path.dirname(root)
    if tracked is None:
        tracked = _tracked_paths(repo)
        if tracked is None:
            errors.append("check 14: `git ls-files` failed; cannot prove one lock per dependency graph")
            return
    tracked_set = set(tracked)
    locks = sorted(p for p in tracked if posixpath.basename(p) == "Cargo.lock")
    if "Cargo.lock" not in locks:
        errors.append("check 14: the root Cargo.lock is not tracked — the workspace graph has no lock")
        return
    packages: dict[str, set[str]] = {}
    for lock in locks:
        try:
            with open(os.path.join(repo, lock), encoding="utf-8") as f:
                parsed = _lock_path_packages(f.read())
        except (OSError, UnicodeDecodeError) as e:
            parsed = f"unreadable ({e})"
        if isinstance(parsed, str):
            errors.append(f"check 14: {lock}: {parsed}; refused")
            continue
        packages[lock] = parsed
    root_pkgs = packages.get("Cargo.lock")
    if root_pkgs is None:
        return
    authoritative = {"Cargo.lock"}
    for lock, pkgs in packages.items():
        if lock == "Cargo.lock":
            continue
        shared = sorted(pkgs.intersection(root_pkgs))
        if shared:
            errors.append(
                f"check 14: {lock} resolves {', '.join(shared)}, which the root Cargo.lock "
                "also resolves — one dependency graph with two locks drifts the first "
                "time an update rewrites only one; make the crate a workspace member "
                "and delete this lock"
            )
        else:
            authoritative.add(lock)

    try:
        doc = _dependabot_doc(root)
    except FileNotFoundError:
        errors.append("check 14: .github/dependabot.yml is missing — nothing proposes updates to the root Cargo.lock")
        return
    except (OSError, yaml.YAMLError) as e:
        errors.append(f"check 14: .github/dependabot.yml refused: {e}")
        return
    updates = doc.get("updates") if isinstance(doc, dict) else None
    if not isinstance(updates, list):
        errors.append("check 14: .github/dependabot.yml has no `updates` list; refused")
        return
    dirs: list[object] = []
    for i, u in enumerate(updates):
        if not isinstance(u, dict):
            errors.append(f"check 14: .github/dependabot.yml updates[{i}] is not a mapping; refused")
            continue
        if u.get("package-ecosystem") != "cargo":
            continue
        one, many = u.get("directory"), u.get("directories")
        if (one is None) == (many is None) or (many is not None and not isinstance(many, list)):
            errors.append(
                f"check 14: .github/dependabot.yml updates[{i}] (cargo) needs exactly one of "
                "`directory` or a `directories` list; refused"
            )
            continue
        dirs.extend([one] if many is None else many)
    for d in dirs:
        if not isinstance(d, str) or not d.startswith("/") or any(c in d for c in "*?[{"):
            errors.append(
                f"check 14: .github/dependabot.yml cargo directory {d!r} is not a literal "
                "absolute path; refused"
            )
            continue
        rel = d.strip("/")
        lock = posixpath.join(posixpath.normpath(rel), "Cargo.lock") if rel else "Cargo.lock"
        if lock not in tracked_set:
            errors.append(
                f"check 14: .github/dependabot.yml cargo directory {d!r} holds no tracked "
                "Cargo.lock — its updates would rewrite a manifest no lock of its own governs"
            )
        elif lock not in authoritative:
            errors.append(
                f"check 14: .github/dependabot.yml cargo directory {d!r} updates {lock}, a "
                "second lock over the root workspace graph; refused"
            )
    if "/" not in dirs:
        errors.append("check 14: .github/dependabot.yml proposes no cargo update for the root Cargo.lock")


# The most Dependabot version-update PRs open at once, over every ecosystem:
# the repository keeps at most three PRs open, so update PRs may hold all of
# that budget only when nothing else is in flight.
DEPENDABOT_OPEN_PR_BUDGET = 3


def check_dependabot_pr_budget(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 18 (see the module docstring)."""
    try:
        doc = _dependabot_doc(root)
    except (OSError, yaml.YAMLError) as e:
        errors.append(f"check 18: .github/dependabot.yml refused: {e}")
        return
    updates = doc.get("updates") if isinstance(doc, dict) else None
    if not isinstance(updates, list):
        errors.append("check 18: .github/dependabot.yml has no `updates` list; refused")
        return
    total = 0
    for i, u in enumerate(updates):
        eco = u.get("package-ecosystem") if isinstance(u, dict) else None
        limit = u.get("open-pull-requests-limit") if isinstance(u, dict) else None
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            errors.append(
                f"check 18: .github/dependabot.yml updates[{i}] ({eco}) needs an integer "
                f"`open-pull-requests-limit` of at least 1, not {limit!r} — an absent limit "
                "means 5 and 0 disables its updates; refused"
            )
            continue
        many = u.get("directories")
        total += limit * (len(many) if isinstance(many, list) and many else 1)
    if total > DEPENDABOT_OPEN_PR_BUDGET:
        errors.append(
            f"check 18: .github/dependabot.yml allows {total} open update PRs over its "
            f"directories, more than DEPENDABOT_OPEN_PR_BUDGET ({DEPENDABOT_OPEN_PR_BUDGET}); "
            "lower an `open-pull-requests-limit`"
        )


# Check 19: the workspace members that keep their own edition and lint table,
# each with its reason. Every other member inherits both from the root.
WORKSPACE_INHERIT_EXEMPT = {
    "src/runtime/rust": (
        "vendored verbatim into every emitted project, where no workspace root "
        "exists to inherit from; it carries its own stricter runtime lint table"
    ),
    "tools/ipe-ffi-inspector": (
        "a CLI whose exit-on-error paths use unwrap/expect/panic under the "
        "token-level panic-scan gate, so its own table relaxes those three lints"
    ),
}


def _load_toml(path: str) -> dict[str, object] | str:
    """`path` parsed as TOML, or the reason it cannot be."""
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        return "is missing"
    except (OSError, tomllib.TOMLDecodeError) as e:
        return f"is unreadable ({e})"


def check_workspace_inheritance(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 19 (see the module docstring)."""
    repo = os.path.dirname(root)
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(top, str):
        errors.append(f"check 19: the root Cargo.toml {top}; refused")
        return
    ws = top.get("workspace")
    members = ws.get("members") if isinstance(ws, dict) else None
    pkg = ws.get("package") if isinstance(ws, dict) else None
    edition = pkg.get("edition") if isinstance(pkg, dict) else None
    lints = ws.get("lints") if isinstance(ws, dict) else None
    if not isinstance(members, list) or not isinstance(edition, str) or not isinstance(lints, dict) or not lints:
        errors.append(
            "check 19: the root Cargo.toml needs a `[workspace] members` list, a "
            "`[workspace.package] edition` and a `[workspace.lints]` table; refused"
        )
        return
    seen: set[str] = set()
    for m in members:
        if not isinstance(m, str) or not m or any(c in m for c in "*?[{") or posixpath.normpath(m) != m:
            errors.append(f"check 19: workspace member {m!r} is not a literal normalized path; refused")
            continue
        seen.add(m)
        where = f"{m}/Cargo.toml"
        doc = _load_toml(os.path.join(repo, m, "Cargo.toml"))
        if isinstance(doc, str):
            errors.append(f"check 19: {where} {doc}; refused")
            continue
        package = doc.get("package")
        own_edition = package.get("edition") if isinstance(package, dict) else None
        own_lints = doc.get("lints")
        if m in WORKSPACE_INHERIT_EXEMPT:
            if own_edition == {"workspace": True} and own_lints == {"workspace": True}:
                errors.append(
                    f"check 19: WORKSPACE_INHERIT_EXEMPT names {m!r}, which inherits the "
                    "workspace edition and lints anyway; drop the stale exemption"
                )
            elif own_edition != edition:
                errors.append(
                    f"check 19: {where} is exempt from inheriting, so its literal edition "
                    f"must equal the workspace's {edition!r}, not {own_edition!r}"
                )
            elif not isinstance(own_lints, dict) or not own_lints or "workspace" in own_lints:
                errors.append(f"check 19: {where} is exempt from inheriting, so it must carry its own `[lints]` table")
            continue
        if own_edition != {"workspace": True}:
            errors.append(
                f"check 19: {where} sets edition {own_edition!r}; a workspace member "
                "inherits it (`edition.workspace = true`)"
            )
        if own_lints != {"workspace": True}:
            errors.append(
                f"check 19: {where} does not inherit the workspace lint policy; it needs "
                "`[lints]` with only `workspace = true`"
            )
    for m in sorted(set(WORKSPACE_INHERIT_EXEMPT) - seen):
        errors.append(f"check 19: WORKSPACE_INHERIT_EXEMPT names {m!r}, which is not a workspace member; drop it")


TEST_CLAIMS = ("ci", "test-claims.yml")
# The count harness runs after the build, so it lives outside the pre-tool
# `.github/ci` tree (check 7); this check proves its wiring from that tree.
WASM_COUNT_SCRIPT = "tools/scripts/wasm-test/wasm_test_count.py"
# Per claimable platform: the runner env key, its value, and the tool (a
# `Cargo.lock` package) whose install provides that runner.
WASM_RUNNERS: dict[str, tuple[str, str, str]] = {
    "wasm32-unknown-unknown": ("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER", "wasm-bindgen-test-runner", "wasm-bindgen"),
}
WASM_RUNNER_CRATES = frozenset({"wasm-bindgen-cli"})
_TOOL_INSTALLER = "taiki-e/install-action"
# The one step `if:` a claim step may carry: the release-only trivial pass.
_CLAIM_STEP_GUARDS = frozenset({"needs.changes.outputs.release_only != 'true'"})
_TEST_RUNS = frozenset({"test", "nextest run", "bench"})
# Options that change the manifest, directory, or config a claimed run reads.
_CLAIM_REDIRECTING = frozenset({"--config", "-C", "-Z", "--manifest-path"})
# The env a claim step may run under, beyond its platform's runner key: per
# key, the values it may hold (`None`: any value). Every other key is refused,
# since cargo, rustc, a build script or the runner could read it to change
# which tests compile or run at an equal count.
_CLAIM_ENV: dict[str, frozenset[str] | None] = {
    "RUSTFLAGS": frozenset({""}),
    "CHROMEDRIVER": frozenset({"chromedriver"}),
    "CARGO_TERM_COLOR": frozenset({"always", "never", "auto"}),
    "CARGO_INCREMENTAL": frozenset({"0", "1"}),
    # Read by other steps of the job (the `ipe` CLI and the geo-clipboard,
    # layout-fill, focus-across-patch, csp-styles, install-offer,
    # page-navigation and control-sync servers);
    # neither cargo nor rustc reads them, and no build script of the tree does
    # (`test_inert_claim_env_unread_by_build_scripts`).
    "IPE_RUNTIME_DIR": None,
    "IPE_GEO_CLIPBOARD_PORT": None,
    "IPE_LAYOUT_FILL_PORT": None,
    "IPE_FOCUS_ACROSS_PATCH_PORT": None,
    "IPE_CSP_STYLES_PORT": None,
    "IPE_INSTALL_OFFER_PORT": None,
    "IPE_INSTALL_OFFER_OFF_PORT": None,
    "IPE_PAGE_NAVIGATION_PORT": None,
    "IPE_CONTROL_SYNC_PORT": None,
}
# The `.cargo/config.toml` a claimed run reads: its admitted tables, the keys
# of `[build]` and of a `[target]` table that applies to the claim platform,
# and the `-C` codegen options its rustflags may pass.  None sets a `cfg`
# (`opt-level` is out: rustc derives `debug_assertions` from it when cargo
# passes no `-C debug-assertions`).
_CLAIM_CONFIG_TABLES = frozenset({"build", "target", "term", "net", "http"})
_CLAIM_CONFIG_BUILD = frozenset({"rustflags", "target", "target-dir", "jobs", "incremental"})
_CLAIM_CONFIG_TARGET = frozenset({"rustflags"})
_CLAIM_CODEGEN = frozenset({"debuginfo", "strip", "codegen-units"})
_TOOL_SPLIT = re.compile(r"[,\s]+")


def _lock_versions(repo: str, name: str) -> list[str] | str:
    """Every `Cargo.lock` version of package `name`, or why the lock is unreadable."""
    lock = _load_toml(os.path.join(repo, "Cargo.lock"))
    if isinstance(lock, str):
        return f"Cargo.lock {lock}"
    pkgs = lock.get("package")
    if not isinstance(pkgs, list):
        return "Cargo.lock has no `[[package]]` list"
    return sorted({p["version"] for p in pkgs if isinstance(p, dict) and p.get("name") == name and isinstance(p.get("version"), str)})


def _claim_env(scopes: tuple[dict, ...]) -> dict[str, object] | str:
    """The env a step runs under: the `env:` of each scope, later scopes
    winning; why not, when an `env:` is no mapping."""
    out: dict[str, object] = {}
    for scope in scopes:
        env = scope.get("env", {})
        if not isinstance(env, dict):
            return "an `env:` of its workflow, job or step is not a literal mapping"
        out.update({str(k): v for k, v in env.items()})
    return out


def _codegen_only(flags: object) -> str | None:
    """Why the rustflags `flags` (a string or a list of strings) could pass
    more than the `_CLAIM_CODEGEN` options, else None."""
    if isinstance(flags, str):
        words = flags.split()
    elif isinstance(flags, list) and all(isinstance(f, str) for f in flags):
        words = [w for f in flags for w in f.split()]
    else:
        return "is not a string or a list of strings"
    i = 0
    while i < len(words):
        word = words[i]
        if word in ("-C", "--codegen"):
            option, i = (words[i + 1] if i + 1 < len(words) else ""), i + 2
        elif word.startswith("--codegen="):
            option, i = word.removeprefix("--codegen="), i + 1
        elif word.startswith("-C"):
            option, i = word.removeprefix("-C"), i + 1
        else:
            return f"passes {word!r}"
        if option.split("=", 1)[0] not in _CLAIM_CODEGEN:
            return f"passes `-C {option}`"
    return None


def _claim_config(repo: str, platform: str) -> str | None:
    """Why the checkout's cargo config could change what a claimed run on
    `platform` compiles, else None."""
    cargo_dir = os.path.join(repo, ".cargo")
    if os.path.lexists(os.path.join(cargo_dir, "config")):
        return "`.cargo/config` is a cargo config this check does not read"
    path = os.path.join(cargo_dir, "config.toml")
    if not os.path.lexists(path):
        return None
    cfg = _load_toml(path)
    if isinstance(cfg, str):
        return f"`.cargo/config.toml` {cfg}"
    extra = sorted(set(cfg) - _CLAIM_CONFIG_TABLES)
    if extra:
        return f"`.cargo/config.toml` sets {extra}, which this check does not read"
    build, targets = cfg.get("build", {}), cfg.get("target", {})
    if not isinstance(build, dict) or not isinstance(targets, dict):
        return "`.cargo/config.toml` [build] or [target] is not a table"
    tables: list[tuple[str, dict, frozenset[str]]] = [("[build]", build, _CLAIM_CONFIG_BUILD)]
    for triple, table in targets.items():
        if not isinstance(table, dict):
            return f"`.cargo/config.toml` [target.{triple}] is not a table"
        if triple == platform or triple.startswith("cfg("):
            tables.append((f"[target.{triple}]", table, _CLAIM_CONFIG_TARGET))
    for where, table, admitted in tables:
        extra = sorted(set(table) - admitted)
        if extra:
            return f"`.cargo/config.toml` {where} sets {extra}, which this check does not read"
        why = _codegen_only(table["rustflags"]) if "rustflags" in table else None
        if why is not None:
            return f"`.cargo/config.toml` {where} rustflags {why}, which could change the tests it compiles"
    return None


def _tool_pins(step: dict) -> list[str]:
    """The `tool:` items of a `taiki-e/install-action` step, else none."""
    uses = step.get("uses")
    if not uses_action(uses, _TOOL_INSTALLER):
        return []
    with_ = step.get("with")
    tool = with_.get("tool") if isinstance(with_, dict) else None
    return [t for t in _TOOL_SPLIT.split(tool) if t] if isinstance(tool, str) else []


@dataclass(frozen=True)
class ClaimRun:
    """A claim step, read once: the cell its bare `cargo test` runs exactly,
    under an env of only `_CLAIM_ENV` keys and the platform's runner, in the
    checkout root, with a cargo config that cannot change what it compiles."""

    cell: claims_table.Cell
    runner_crate: str


def _claimed_cell(
    cmd: shell_lex.Command, run: str, by_key: dict[tuple[str, str, str], claims_table.Cell]
) -> claims_table.Cell | str:
    """The cell the pipeline ending in `cmd` runs exactly, else why none."""
    if "${{" in run:
        return "its `run:` holds a workflow expression"
    src = cmd.pipe_source
    if src is None:
        return "its runner output is not piped into the count"
    if shell_lex.trim(run) != f"{' '.join(src)} | {' '.join(cmd.words)}":
        return "its `run:` is not exactly `cargo test … | python3 " + WASM_COUNT_SCRIPT + " N`"
    words = shell_lex.literal_words(src + cmd.words)
    if isinstance(words, str):
        return (
            f"its word {words!r} is not literal (only [{shell_lex.LITERAL_WORD_CHARS}]), "
            "so the shell could expand it into arguments this check does not read"
        )
    if src[:1] != ["cargo"]:
        return "its runner command is not a bare `cargo` (no env assignment, wrapper, or path)"
    args = [w.text for w in words[1 : len(src)]]
    if "--" in args:
        return "it passes arguments after `--`, which this check does not read"
    redirecting = next((w for w in args if cargo_invocation._option(w, _CLAIM_REDIRECTING, frozenset()) is not None), None)
    if redirecting is not None:
        return f"its {redirecting!r} changes what cargo reads, which this check does not follow"
    inv = cargo_invocation.parse(args)
    if isinstance(inv, str):
        return f"its runner command is unreadable: {inv}"
    if inv.toolchain is not None:
        return f"it picks toolchain `+{inv.toolchain}`, whose cfgs and build scripts may differ from the pinned one"
    if inv.subcommand not in _TEST_RUNS:
        return f"`cargo {inv.subcommand}` runs no test"
    if len(inv.packages) != 1 or inv.workspace:
        return "it does not select exactly one package by `-p`"
    sel = inv.selection
    if sel == cargo_invocation.ExplicitTargets(lib=True):
        target = "lib"
    elif isinstance(sel, cargo_invocation.ExplicitTargets) and len(sel.tests) == 1 and sel == cargo_invocation.ExplicitTargets(tests=sel.tests):
        target = "test:" + next(iter(sel.tests))
    else:
        return "it does not select exactly one target (`--lib` or one `--test`)"
    if not inv.target:
        return "it names no `--target`, so it tests the host"
    key = (inv.packages[0], target, inv.target)
    cell = by_key.get(key)
    if cell is None:
        return f"it tests {' '.join(key)}, which no cell of test-claims.yml lists"
    missing = cell.features - inv.features
    if missing and not inv.all_features:
        return f"it lacks feature(s) {sorted(missing)} the cell is counted under"
    if inv.filtered or inv.no_run:
        return "it filters or skips the tests it counts"
    if cmd.words[2:] != [str(cell.expect_tests)]:
        return f"it counts {' '.join(cmd.words[2:])!r}, but the cell claims {cell.expect_tests}"
    return cell


def _claim_run(
    cmd: shell_lex.Command,
    run: str,
    scopes: tuple[dict, dict, dict],
    job_id: str,
    repo: str,
    by_key: dict[tuple[str, str, str], claims_table.Cell],
) -> ClaimRun | str:
    """The claim the step `scopes[2]` (of job `job_id`, workflow and job
    `scopes[:2]`) makes with the pipeline ending in `cmd`, else the refusal."""
    cell = _claimed_cell(cmd, run, by_key)
    if isinstance(cell, str):
        return f"pipes a test run into the count, but {cell}"
    wf, job, st = scopes
    claim = f"claims {' '.join(cell.key)}, but"
    if cell.owner != job_id:
        return f"{claim} the cell's owner is {cell.owner!r}, not this job"
    if "container" in job:
        return f"{claim} its job runs in a `container:`, whose image and `container.env` env this check does not read"
    if st.get("shell") != "bash":
        return f"{claim} it lacks `shell: bash`, so a failing runner would not fail the pipeline"
    if st.get("continue-on-error", False) is not False or job.get("continue-on-error", False) is not False:
        return f"{claim} a `continue-on-error` would let a red count pass"
    if "working-directory" in st or _default_wd(job) is not None or _default_wd(wf) is not None:
        return f"{claim} it sets a `working-directory`, so cargo reads another directory's config"
    if "if" in st and st["if"] not in _CLAIM_STEP_GUARDS:
        return f"{claim} its `if: {st['if']}` could skip the count"
    runner = WASM_RUNNERS.get(cell.platform)
    if runner is None:
        return f"{claim} platform {cell.platform} has no runner this check proves"
    env = _claim_env(scopes)
    if isinstance(env, str):
        return f"{claim} {env}"
    if env.get(runner[0]) != runner[1]:
        return f"{claim} {runner[0]} is not {runner[1]!r} for this step"
    for key, value in sorted(env.items()):
        if key == runner[0]:
            continue
        if key not in _CLAIM_ENV:
            return f"{claim} its env sets {key}, which could change the tests cargo compiles or the runner runs"
        admitted = _CLAIM_ENV[key]
        if not isinstance(value, str) or (admitted is not None and value not in admitted):
            return f"{claim} its env sets {key} to {value!r}, not one of {sorted(admitted or ())}"
    why = _claim_config(repo, cell.platform)
    if why is not None:
        return f"{claim} {why}"
    return ClaimRun(cell, runner[2])


def check_test_claims(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 20 (see the module docstring)."""
    root = wfs.root
    repo = os.path.dirname(root)
    cells = claims_table.load_cells(os.path.join(root, *TEST_CLAIMS))
    if isinstance(cells, str):
        errors.append(f"check 20: {cells}; refused")
        return
    by_key = {c.key: c for c in cells}
    tool_versions: dict[str, str] = {}
    for tool in sorted({t for _, _, t in WASM_RUNNERS.values()}):
        got = _lock_versions(repo, tool)
        if isinstance(got, str) or len(got) != 1:
            errors.append(f"check 20: Cargo.lock must hold exactly one {tool} version, got {got!r}; refused")
            return
        tool_versions[tool] = got[0]
    claims: dict[tuple[str, str, str], list[str]] = {c.key: [] for c in cells}
    owner_jobs: dict[str, tuple[str, dict]] = {}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            job, loc_job = wj.raw, f"{wf.fname}: job {wj.job_id!r}"
            steps = job.get("steps") if isinstance(job.get("steps"), list) else []
            claimed_lines: list[str] = []
            pinned: set[str] = set()
            for i, st in enumerate(steps):
                if not isinstance(st, dict):
                    continue
                loc = f"{loc_job} step {i} ({st.get('name') or st.get('uses') or '<unnamed>'})"
                for pin in _tool_pins(st):
                    name = pin.split("@", 1)[0]
                    if name in tool_versions:
                        if pin != f"{name}@{tool_versions[name]}":
                            errors.append(
                                f"check 20: {loc} installs {pin!r}; the runner must be "
                                f"{name}@{tool_versions[name]}, the Cargo.lock version; refused"
                            )
                        else:
                            pinned.add(name)
                run = st.get("run")
                if not isinstance(run, str):
                    continue
                for text in _shell_texts(run):
                    for cmd in shell_lex.split_commands(text):
                        if not any(os.path.basename(w) == "wasm_test_count.py" for w in cmd.words):
                            continue
                        words = cmd.words
                        if len(words) != 3 or words[:2] != ["python3", WASM_COUNT_SCRIPT]:
                            errors.append(
                                f"check 20: {loc} runs the count as {' '.join(words)!r}, not "
                                f"`python3 {WASM_COUNT_SCRIPT} N`; refused"
                            )
                            continue
                        claim = _claim_run(cmd, run, (wf.doc, job, st), wj.job_id, repo, by_key)
                        if isinstance(claim, str):
                            errors.append(f"check 20: {loc} {claim}; refused")
                            continue
                        key, crate = claim.cell.key, claim.runner_crate
                        if crate not in pinned:
                            errors.append(
                                f"check 20: {loc} claims {' '.join(key)}, but no earlier step of the job "
                                f"installs {crate}@{tool_versions.get(crate, '?')}; refused"
                            )
                            continue
                        claimed_lines.append(" ".join(cmd.pipe_source or []))
                        claims[key].append(loc)
                        owner_jobs[wj.job_id] = (wf.fname, job)
            for found in _job_cargo(job, repo, wf.doc):
                inv = found.invocation
                if isinstance(inv, str):
                    if "wasm32" in found.line:
                        errors.append(f"check 20: {loc_job} runs `{found.line}`, which this check cannot read: {inv}; refused")
                    continue
                if inv.subcommand == "install" and any(c.split("@", 1)[0] in WASM_RUNNER_CRATES for c in inv.install_crates):
                    errors.append(
                        f"check 20: {loc_job} runs `{found.line}`; install the runner through the pinned "
                        f"{_TOOL_INSTALLER} step instead; refused"
                    )
                if inv.subcommand not in _TEST_RUNS or inv.no_run or not (inv.target or "").startswith("wasm32"):
                    continue
                if found.line in claimed_lines:
                    claimed_lines.remove(found.line)
                    continue
                errors.append(
                    f"check 20: {loc_job} runs `{found.line}` on a wasm32 target outside a claim step; "
                    f"pipe it into {WASM_COUNT_SCRIPT} under a cell of test-claims.yml; refused"
                )
    for key, locs in claims.items():
        if not locs:
            errors.append(f"check 20: cell {' '.join(key)} is claimed by no step of its owner {by_key[key].owner!r}; refused")
        elif len(locs) > 1:
            errors.append(f"check 20: cell {' '.join(key)} is claimed by {len(locs)} steps ({'; '.join(locs)}); refused")
    if not owner_jobs:
        return
    try:
        manifest = read_manifest(os.path.join(root, "ci", "check-manifest.yml"))
        with open(os.path.join(root, "ci", "required-set.json")) as f:
            required = {c for c, _ in check_required_set.parse_pairs(json.load(f), "ci/required-set.json")}
    except (OSError, ValueError, yaml.YAMLError, check_required_set.Refused) as e:
        errors.append(f"check 20: the manifest or required set is unreadable: {e}; refused")
        return
    entries = manifest.get("checks") if isinstance(manifest, dict) else None
    entries = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
    for job_id, (fname, job) in sorted(owner_jobs.items()):
        name = job.get("name", job_id)
        if not isinstance(name, str) or "${{" in name:
            errors.append(f"check 20: owner job {job_id!r} has no literal context name; refused")
            continue
        # An owner job reports as its own context and through every entry
        # whose `aggregates:` names it (check 1), whose verdict it feeds: its
        # red count blocks a merge when any of them is a required gate or a
        # nightly-gate of this workflow.
        own = [e for e in entries if e.get("context") == name and e.get("producer") == fname]
        aggregating = [e for e in entries if e.get("producer") == fname and job_id in (e.get("aggregates") or [])]
        reporting = own + aggregating
        if not reporting:
            errors.append(f"check 20: owner job {job_id!r} ({name!r}) has no manifest entry produced by {fname}; refused")
        elif not any(
            (e.get("disposition") == "gate" and e.get("context") in required) or e.get("disposition") == "nightly-gate"
            for e in reporting
        ):
            disps = ", ".join(f"{e.get('context')!r} is {e.get('disposition')!r}" for e in reporting)
            errors.append(
                f"check 20: owner job {job_id!r} ({name!r}) reports through {disps}, none a required gate or a "
                "nightly-gate, so its red count blocks nothing; refused"
            )


IPE_BUILD_PRODUCER = "build-tools"
IPE_BUILD_ARTIFACTS = frozenset({"ci-ipe-release", "ci-build-tools"})
IPE_RELEASE_ARTIFACT = "ci-ipe-release"
IPE_PACKAGE = "ipe"
IPE_PACKAGE_DIR = "src/ipe-cli"
# Cargo subcommands that compile the selected package's binary.
_CARGO_COMPILES = frozenset({"build", "run", "rustc", "install"})
WORKFLOW_PATTERNS = ("*.yml", "*.yaml")


def _workflow_files(root: str) -> list[str]:
    """Every workflow file under `root`, both extensions."""
    return sorted(f for pat in WORKFLOW_PATTERNS for f in glob.glob(os.path.join(root, "workflows", pat)))


def _read_action(path: str) -> object:
    """A local action's `action.yml`/`action.yaml`, parsed: the one load of an
    action file. Raises `OSError`/`yaml.YAMLError` for the caller to refuse."""
    with open(path, encoding="utf-8") as f:
        return strict_yaml.safe_load(f)


def _local_action_files(root: str) -> list[str]:
    """Every local composite action definition under `root`, both extensions."""
    return sorted(
        f for name in ("action.yml", "action.yaml") for f in glob.glob(os.path.join(root, "actions", "*", name))
    )


def _names_ipe_dir(path: str) -> bool:
    """`path` (a manifest or a crate directory) is the `ipe` package's."""
    p = posixpath.normpath(path.removesuffix("/Cargo.toml") if path.endswith("/Cargo.toml") else path)
    return p == IPE_PACKAGE_DIR or p.endswith("/" + IPE_PACKAGE_DIR)


def _default_wd(container: dict) -> str | None:
    defaults = container.get("defaults")
    run = defaults.get("run") if isinstance(defaults, dict) else None
    wd = run.get("working-directory") if isinstance(run, dict) else None
    return wd if isinstance(wd, str) else None


def _steps_cargo(
    steps: object, repo: str, wd: str | None, depth: int = 0, unconditional: bool = False
) -> list[cargo_invocation.Found]:
    """Every cargo invocation `steps` run, each with its directory: every
    `run:` (here-document bodies included) from its `working-directory` (else
    `wd`), and the steps of each local composite action a step `uses`. With
    `unconditional`, a step (at any action depth) that has an `if:` or a
    masking `continue-on-error` is left out: it can be skipped or fail while
    its job succeeds."""
    out: list[cargo_invocation.Found] = []
    for st in steps if isinstance(steps, list) else []:
        if not isinstance(st, dict):
            continue
        if unconditional and not _unconditional_step(st):
            continue
        uses = st.get("uses")
        if isinstance(uses, str) and uses.startswith("./"):
            target = posixpath.normpath(uses.split("@", 1)[0])
            found = [os.path.join(repo, target, n) for n in ("action.yml", "action.yaml")]
            found = [f for f in found if os.path.isfile(f)]
            if depth >= LOCAL_ACTION_DEPTH_LIMIT or len(found) != 1:
                why = "nests local actions too deep" if found else "has no single action.yml/action.yaml"
                out.append(cargo_invocation.Found(uses, f"local action {uses!r} {why}", None))
                continue
            try:
                action = _read_action(found[0])
            except (OSError, yaml.YAMLError) as e:
                out.append(cargo_invocation.Found(uses, f"local action {uses!r} is unreadable: {e}", None))
                continue
            runs = action.get("runs") if isinstance(action, dict) else None
            if isinstance(runs, dict) and runs.get("using") == "composite":
                out.extend(_steps_cargo(runs.get("steps"), repo, None, depth + 1, unconditional))
            continue
        run = st.get("run")
        if not isinstance(run, str):
            continue
        step_wd = st.get("working-directory")
        where = step_wd if isinstance(step_wd, str) else wd
        cwd = "" if where is None else cargo_invocation.resolve("", where)
        for text in _shell_texts(run):
            out.extend(cargo_invocation.in_shell(text, cwd))
    return out


def _job_cargo(job: dict, repo: str, doc: object, unconditional: bool = False) -> list[cargo_invocation.Found]:
    """Every cargo invocation of `job` (see `_steps_cargo`); its default
    directory is the job's `defaults.run.working-directory`, else the
    workflow's."""
    wd = _default_wd(job)
    if wd is None and isinstance(doc, dict):
        wd = _default_wd(doc)
    return _steps_cargo(job.get("steps"), repo, wd, unconditional=unconditional)


def _workspace_layout(repo: str, tracked: list[str] | None) -> cargo_invocation.Layout | str:
    """The root workspace `Layout`, or why it cannot be read."""
    if tracked is None:
        tracked = _tracked_paths(repo)
        if tracked is None:
            return "`git ls-files` failed"
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(top, str):
        return f"root Cargo.toml {top}"
    return cargo_invocation.layout(top, tracked, lambda d: _ignored(repo, posixpath.join(d, "Cargo.toml")))


def _ignored(repo: str, path: str) -> bool:
    """`path` matches the checkout's ignore rules; False when git cannot say
    (so a directory is never taken for build output without proof)."""
    try:
        done = subprocess.run(
            ["git", "-C", repo, "check-ignore", "-q", "--no-index", "--", path], capture_output=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _ipe_build(found: cargo_invocation.Found, layout: cargo_invocation.Layout) -> bool | str:
    """Whether one invocation compiles the `ipe` package, or why that cannot
    be read."""
    inv = found.invocation
    if isinstance(inv, str):
        return inv
    if inv.subcommand not in _CARGO_COMPILES:
        return False
    if inv.subcommand == "install":
        if any(c.split("@", 1)[0] == IPE_PACKAGE for c in inv.install_crates):
            return True
        if inv.install_path is None:
            return False
        path = cargo_invocation.resolve(found.cwd, inv.install_path)
        return path == IPE_PACKAGE_DIR or _names_ipe_dir(inv.install_path)
    for spec in inv.packages:
        if any(c in spec for c in "*?["):
            return f"package spec {spec!r} is a pattern this check cannot resolve"
        name = spec.rsplit("#", 1)[-1].split("@", 1)[0]
        if name == IPE_PACKAGE or ("#" in spec and _names_ipe_dir(spec.split("#", 1)[0].split("://", 1)[-1])):
            return True
    if IPE_PACKAGE in inv.bins:
        return True
    if inv.manifest_path is not None and _names_ipe_dir(inv.manifest_path):
        return True
    sel = cargo_invocation.select(inv, found.cwd, layout)
    if isinstance(sel, str):
        return sel
    # `--workspace` where the manifest is unknown may be the root's: fail closed.
    return sel.whole_workspace or IPE_PACKAGE_DIR in sel.dirs or (inv.workspace and not sel.known)


def _builds_ipe(job: dict, repo: str, layout: cargo_invocation.Layout, doc: object = None) -> list[str]:
    """Each cargo command of `job` that compiles `ipe`, or a refusal for one
    this check cannot read."""
    hits: list[str] = []
    for found in _job_cargo(job, repo, doc):
        got = _ipe_build(found, layout)
        if got is True:
            hits.append(found.line)
        elif isinstance(got, str):
            hits.append(f"{found.line} (unreadable: {got})")
    return hits


def _artifact_steps(job: dict, action: str) -> set[str]:
    out: set[str] = set()
    for st in job.get("steps") or []:
        if not isinstance(st, dict):
            continue
        uses, with_ = st.get("uses"), st.get("with")
        if uses_action(uses, f"actions/{action}-artifact"):
            name = with_.get("name") if isinstance(with_, dict) else None
            out.add(name if isinstance(name, str) else "")
    return out


def check_one_ipe_build(wfs: WorkflowSet, errors: list[str], tracked: list[str] | None = None) -> None:
    """Check 15 (see the module docstring). Refuses, never skips, a shape it
    cannot read."""
    repo = os.path.dirname(wfs.root)
    layout = _workspace_layout(repo, tracked)
    if isinstance(layout, str):
        errors.append(f"check 15: {layout}; cannot tell what a cargo command builds")
        return
    wf = wfs.get(FAST_GATE_WORKFLOW)
    if wf is None or not wf.jobs:
        errors.append(f"check 15: {FAST_GATE_WORKFLOW} is not a loaded workflow with a `jobs:` mapping")
        return
    doc = wf.doc
    producer = wf.job(IPE_BUILD_PRODUCER)
    producer = producer.raw if producer is not None else None
    if producer is None:
        errors.append(f"check 15: producer {IPE_BUILD_PRODUCER!r} is not a job of {FAST_GATE_WORKFLOW}")
    else:
        if not any("unreadable" not in h for h in _builds_ipe(producer, repo, layout, doc)):
            errors.append(f"check 15: producer {IPE_BUILD_PRODUCER!r} does not build the `ipe` package")
        if IPE_RELEASE_ARTIFACT not in _artifact_steps(producer, "upload"):
            errors.append(f"check 15: producer {IPE_BUILD_PRODUCER!r} does not upload {IPE_RELEASE_ARTIFACT!r}")
    for wj in wf.jobs:
        jid, job = wj.job_id, wj.raw
        if jid != IPE_BUILD_PRODUCER:
            for hit in _builds_ipe(job, repo, layout, doc):
                errors.append(
                    f"check 15: job {jid!r} compiles `ipe` ({hit!r}); only {IPE_BUILD_PRODUCER!r} "
                    f"builds it — download {IPE_RELEASE_ARTIFACT!r} instead"
                )
        downloads = _artifact_steps(job, "download")
        # A download with no literal `name` (all artifacts, or a `pattern`)
        # may fetch the producer's, so it needs the producer too.
        wanted = sorted(downloads.intersection(IPE_BUILD_ARTIFACTS) | ({"<unnamed>"} if "" in downloads else set()))
        if wanted:
            if IPE_BUILD_PRODUCER not in wj.needs:
                errors.append(
                    f"check 15: job {jid!r} downloads {wanted} without `needs: {IPE_BUILD_PRODUCER}`; "
                    "it could start before the artifact exists"
                )


DRIFT_ASSERTION = drift_assertion.SCRIPT


def _untracked_blind_diffs(lines: list[str]) -> list[str]:
    """The drift assertions among the quote-removed commands in `lines` that
    are blind to a file git does not track yet (`drift_assertion.parse`)."""
    return [a.command for line in lines for a in drift_assertion.parse(line.split()) if not a.sees_untracked]


def check_drift_sees_untracked(wfs: WorkflowSet, errors: list[str], manifest: str | None = None) -> None:
    """Check 17 (see the module docstring). Refuses, never skips, a file it
    cannot read; a workflow the load refused is absent from `wfs`, its
    refusal on record."""
    root = wfs.root
    fix = f"assert with {DRIFT_ASSERTION}, which also fails on untracked output"
    sources: list[tuple[str, list[tuple[str, object]]]] = [
        (os.path.join("workflows", wf.fname), [(f"job {wj.job_id!r}", wj.raw.get("steps")) for wj in wf.jobs])
        for wf in wfs.workflows
    ]
    for path in _local_action_files(root):
        name = os.path.relpath(path, root)
        try:
            doc = _read_action(path)
        except (OSError, yaml.YAMLError) as e:
            errors.append(f"check 17: cannot read {path}: {e}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"check 17: {name} is not a mapping; refused")
            continue
        runs_ = doc.get("runs")
        sources.append((name, [("composite steps", runs_.get("steps"))] if isinstance(runs_, dict) else []))
    for name, groups in sources:
        for what, steps in groups:
            runs = [
                st["run"]
                for st in (steps if isinstance(steps, list) else [])
                if isinstance(st, dict) and isinstance(st.get("run"), str)
            ]
            for line in _untracked_blind_diffs(_quote_removed(runs)):
                errors.append(f"check 17: {name} {what} runs `{line}`, blind to new generated files; {fix}")
    where = manifest or os.path.join(root, "ci", "check-manifest.yml")
    try:
        mdoc = read_manifest(where)
    except (OSError, yaml.YAMLError) as e:
        errors.append(f"check 17: cannot read {where}: {e}")
        return
    checks = mdoc.get("checks") if isinstance(mdoc, dict) else None
    if not isinstance(checks, list):
        errors.append(f"check 17: {where} has no `checks:` list")
        return
    for entry in checks:
        local = entry.get("local") if isinstance(entry, dict) else None
        run = local.get("run") if isinstance(local, dict) else None
        cmds = [c.get("cmd") if isinstance(c, dict) else c for c in run or []]
        texts = [c for c in cmds if isinstance(c, str)]
        for line in _untracked_blind_diffs(_quote_removed(texts)):
            errors.append(f"check 17: manifest context {entry.get('context')!r} runs `{line}` locally, blind to new generated files; {fix}")


_SCOPE_REF = re.compile(r"needs\.changes\.outputs\.([A-Za-z_][A-Za-z0-9_-]*)")
_LOCK_DEPS = re.compile(r"^dependencies = \[(.*?)^\]", re.M | re.S)
_MANIFEST_PACKAGE_NAME = re.compile(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', re.M | re.S)
# A `../` literal that names something past its parents (`"../x"`, not `"../.."`).
_PARENT_LITERAL = re.compile(r'"(/?(?:\.\./)+[^"\\/.][^"\\]*)"')
# Cargo subcommands whose selection names packages to compile and run.
_CARGO_SELECTING = cargo_invocation.COMPILING - {"install", "package", "publish"}


def _lock_graph(text: str) -> dict[str, set[str]] | str:
    """Each path package of a `Cargo.lock` mapped to the path packages it
    depends on, or why the text is refused."""
    blocks = _LOCK_PACKAGE.split(text)
    if len(blocks) < 2:
        return "declares no [[package]]"
    deps: dict[str, list[str]] = {}
    for i, block in enumerate(blocks[1:], 1):
        name = re.search(r'^name = "([^"]+)"\s*$', block, re.M)
        if name is None:
            return f"[[package]] #{i} has no name"
        if re.search(r"^source = ", block, re.M):
            continue
        m = _LOCK_DEPS.search(block)
        listed = re.findall(r'"([^"]+)"', m.group(1)) if m else []
        deps.setdefault(name.group(1), []).extend(d.split(" ", 1)[0] for d in listed)
    return {n: {d for d in ds if d in deps} for n, ds in deps.items()}


def _selected_packages(
    job: dict, repo: str, layout: cargo_invocation.Layout, doc: object = None
) -> tuple[list[str], list[str]] | str:
    """The package names and member directories `job`'s cargo commands
    select, or why that selection cannot be read."""
    names: list[str] = []
    dirs: list[str] = []
    for found in _job_cargo(job, repo, doc):
        inv = found.invocation
        if isinstance(inv, str):
            return f"`{found.line}` is unreadable: {inv}"
        if inv.subcommand not in _CARGO_SELECTING:
            continue
        sel = cargo_invocation.select(inv, found.cwd, layout)
        if isinstance(sel, str):
            return sel
        if sel.whole_workspace:
            return f"`{found.line}` selects the whole workspace"
        if sel.bins and not sel.packages and not sel.dirs:
            return f"`{found.line}` selects by `--bin` alone; name its package with `-p`"
        for val in sel.packages:
            if not val or any(c in val for c in "*?[#") or "://" in val:
                return f"`{found.line}` has a package spec this check cannot resolve"
            names.append(val.split("@", 1)[0])
        dirs.extend(sel.dirs)
    return names, dirs


def check_scoped_package_coverage(wfs: WorkflowSet, errors: list[str], tracked: list[str] | None = None) -> None:
    """Check 16 (see the module docstring). Refuses, never skips, a shape it
    cannot read; a workflow the load refused is absent from `wfs`, its
    refusal on record."""
    repo = os.path.dirname(wfs.root)
    if tracked is None:
        tracked = _tracked_paths(repo)
        if tracked is None:
            errors.append("check 16: `git ls-files` failed; cannot prove scoped jobs cover their packages")
            return
    layout = _workspace_layout(repo, tracked)
    if isinstance(layout, str):
        errors.append(f"check 16: {layout}; cannot tell what a cargo command compiles")
        return
    narrow = set(change_class.SCOPES) - {"code"}
    scoped: list[tuple[str, str, list[str], list[str], list[str]]] = []
    for wf in wfs.workflows:
        name, doc = wf.fname, wf.doc
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if not isinstance(job.get("if"), str):
                continue
            scopes = sorted(set(_SCOPE_REF.findall(job["if"])).intersection(narrow))
            if not scopes:
                continue
            got = _selected_packages(job, repo, layout, doc)
            if isinstance(got, str):
                errors.append(f"check 16: {name} job {jid!r} is scoped on {scopes} but {got}; refused")
                continue
            pkgs, pkg_dirs = got
            if pkgs or pkg_dirs:
                scoped.append((name, str(jid), scopes, pkgs, pkg_dirs))
    if not scoped:
        return

    try:
        with open(os.path.join(repo, "Cargo.lock"), encoding="utf-8") as f:
            graph = _lock_graph(f.read())
    except (OSError, UnicodeDecodeError) as e:
        graph = f"unreadable ({e})"
    if isinstance(graph, str):
        errors.append(f"check 16: root Cargo.lock: {graph}; refused")
        return
    dirs: dict[str, str] = {}
    for m in sorted(p for p in tracked if posixpath.basename(p) == "Cargo.toml"):
        try:
            with open(os.path.join(repo, m), encoding="utf-8") as f:
                found = _MANIFEST_PACKAGE_NAME.search(f.read())
        except (OSError, UnicodeDecodeError):
            found = None
        if found is None or found.group(1) not in graph:
            continue
        if found.group(1) in dirs:
            errors.append(f"check 16: package {found.group(1)!r} is declared by two manifests; refused")
            continue
        dirs[found.group(1)] = posixpath.dirname(m)

    by_dir = {d: n for n, d in dirs.items()}
    for wf, jid, scopes, pkgs, pkg_dirs in scoped:
        closure: set[str] = set()
        stack = list(pkgs)
        for d in pkg_dirs:
            if d not in by_dir:
                errors.append(f"check 16: {wf} job {jid!r} compiles {d!r}, not a path package of the root workspace")
                continue
            stack.append(by_dir[d])
        while stack:
            n = stack.pop()
            if n in closure:
                continue
            if n not in graph or n not in dirs:
                errors.append(f"check 16: {wf} job {jid!r} selects {n!r}, not a path package of the root workspace")
                closure.add(n)
                continue
            closure.add(n)
            stack.extend(graph[n])
        crate_dirs = sorted({dirs[n] for n in closure if n in dirs})
        reached: set[str] = set()
        for d in crate_dirs:
            prefix = d + "/" if d else ""
            for f in tracked:
                if not f.startswith(prefix):
                    continue
                reached.add(f)
                if not f.endswith(change_class.CODE_SUFFIXES):
                    continue
                try:
                    with open(os.path.join(repo, f), encoding="utf-8") as fh:
                        text = fh.read()
                except (OSError, UnicodeDecodeError):
                    continue
                for lit in _PARENT_LITERAL.findall(text):
                    for base in (d, posixpath.dirname(f)):
                        target = change_class._norm(posixpath.join(base, lit.lstrip("/")))
                        if target is None:
                            continue
                        under = target + "/" if target else ""
                        reached.update(t for t in tracked if t == target or t.startswith(under))
        # PROSE is proven unreachable by `change_class.guard()`, so it never counts.
        missed = sorted(
            f for f in reached if not change_class.is_prose(f) and not any(change_class.forces(sc, f) for sc in scopes)
        )
        if missed:
            shown = ", ".join(missed[:5]) + (f" (+{len(missed) - 5} more)" if len(missed) > 5 else "")
            errors.append(
                f"check 16: {wf} job {jid!r} skips unless {scopes} runs, yet it compiles or reads "
                f"{len(missed)} file(s) no such scope forces: {shown} — extend the scope in "
                ".github/ci/change_class.py"
            )


def _tracked_paths(repo: str) -> list[str] | None:
    try:
        out = subprocess.run(
            ["git", "-C", repo, "ls-files", "-z"], capture_output=True, check=True, timeout=60
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def check_trust_roots(errors: list[str], root: str = REPO_ROOT, tracked: list[str] | None = None) -> None:
    """Check 12b (see the module docstring). `tracked` defaults to the
    repository's `git ls-files`."""
    path = os.path.join(root, "CODEOWNERS")
    try:
        roots = trust_roots.load_codeowners(path)
    except FileNotFoundError:
        errors.append(".github/CODEOWNERS is missing — it is the trust-root SSOT")
        return
    except (OSError, trust_roots.CodeownersError) as e:
        errors.append(f".github/CODEOWNERS refused: {e}")
        return
    if tracked is None:
        tracked = _tracked_paths(os.path.dirname(root))
        if tracked is None:
            errors.append("check 12: `git ls-files` failed; cannot prove every CODEOWNERS rule is live")
            return
    for rule in roots.rules:
        if not any(rule.matches(p) for p in tracked):
            errors.append(
                f".github/CODEOWNERS line {rule.line}: {rule.pattern!r} matches no tracked file "
                "(a typo'd rule protects nothing)"
            )
    for p in TRUST_ROOT_MACHINERY:
        if not roots.is_trust_root(p):
            errors.append(f"{p} is not a trust root in .github/CODEOWNERS — the guard would not guard itself")
    for p in tracked:
        if p.startswith(".github/") and p not in TRUST_ROOT_MACHINERY and not roots.is_trust_root(p):
            errors.append(
                f"{p} is under .github/ but is not a trust root in .github/CODEOWNERS — "
                "GitHub reads workflows and actions from there, and the verifiers import "
                "their helpers from there"
            )
    for p in _STRAY_CODEOWNERS:
        if p in tracked:
            errors.append(f"{p}: a second CODEOWNERS file; .github/CODEOWNERS is the only trust-root list")
    for p in _ci_run_scripts(root, tracked):
        if not roots.is_trust_root(p):
            errors.append(
                f"{p} is run by CI but is not a trust root in .github/CODEOWNERS — "
                "an outside PR could rewrite what that gate proves"
            )


def _ci_run_scripts(root: str, tracked: list[str]) -> list[str]:
    """Tracked scripts (by `_SCRIPT_SUFFIXES`) that a workflow or local action
    names by their repository path, bare or `./`-prefixed. A script reached
    only through `working-directory:` plus a relative name is not seen."""
    scripts = [p for p in tracked if p.endswith(_SCRIPT_SUFFIXES)]
    if not scripts:
        return []
    texts: list[str] = []
    for pattern in ("workflows/*.yml", "workflows/*.yaml", "actions/**/*.yml", "actions/**/*.yaml"):
        for path in sorted(glob.glob(os.path.join(root, pattern), recursive=True)):
            with open(path, encoding="utf-8", errors="surrogateescape") as f:
                texts.append(f.read())
    found: set[str] = set()
    for p in scripts:
        pat = re.compile(r"(?:(?<=\./)|(?<![A-Za-z0-9_./-]))" + re.escape(p) + r"(?![A-Za-z0-9_./-])")
        if any(pat.search(t) for t in texts):
            found.add(p)
    return sorted(found)


def _env_keys_folded(env: dict) -> set[str]:
    return {str(k).casefold() for k in env}


def _scoped_env(container: dict, loc: str, errors: list[str]) -> dict:
    """Extract an `env:` mapping at one scope (workflow/job/step/container/
    service), failing CLOSED when `env:` is present but not a plain mapping
    (e.g. `env: ${{ fromJSON(vars.E) }}`) — such a value's keys cannot be
    determined statically, so "it does not set a rustc-wiring key" cannot
    be proven and must never be assumed (PRINCIPLES §1: fail closed absent
    proof of safety). A missing `env:` is simply empty, not an error.
    """
    if not isinstance(container, dict) or "env" not in container:
        return {}
    e = container["env"]
    if isinstance(e, dict):
        return e
    errors.append(
        f"{loc}: env: is not a plain mapping (got {type(e).__name__}: {e!r}) — "
        "cannot verify it does not set a rustc-wiring key; refused fail-closed"
    )
    return {}


@dataclass(frozen=True)
class StepPolicy:
    """Repo facts the per-step audits check against.

    `env_allowlist` holds the keys `ci/github-env.sh` may write; it is empty
    when the allowlist cannot be established, so every helper call is refused.
    `repo_top` is the checkout root a `working-directory:` resolves from.
    `workspace` is what the audited text's job may find in its workspace: the
    protected-tree write scan runs only where a checkout can exist.
    """

    env_allowlist: frozenset[str]
    repo_top: str
    workspace: Workspace


def _github_env_key_refusal(key: str) -> str | None:
    """Why `key` may never be an allowlisted env-file key, or None."""
    if not GITHUB_ENV_KEY_RE.match(key):
        return "is not a CI_JOB_-prefixed upper-case identifier"
    if RUSTC_WIRING_TEXT_RE.search(key):
        return "wraps or replaces rustc"
    if key in GITHUB_ENV_KEY_EXACT_REFUSED or key.startswith(GITHUB_ENV_KEY_REFUSED_PREFIXES):
        return "steers the runner, a toolchain, a loader, or an interpreter"
    return None


def load_github_env_allowlist(errors: list[str], root: str = REPO_ROOT) -> frozenset[str]:
    """The keys `ci/github-env.sh` may write, one per line.

    `#` comments and blank lines are skipped. A malformed, duplicate, or
    refused key is an error; an unreadable file is an error and yields the
    empty set (fail closed).
    """
    path = os.path.join(root, "ci", "github-env-allowlist.txt")
    where = os.path.relpath(path, os.path.dirname(root))
    try:
        with open(path) as f:
            lines = f.read().split("\n")
    except OSError as e:
        errors.append(f"{where}: cannot be read ({e}) — no env-file key can be allowed; refused")
        return frozenset()
    keys: set[str] = set()
    for n, line in enumerate(lines, 1):
        if line == "" or line.startswith("#"):
            continue
        why = _github_env_key_refusal(line)
        if why is not None:
            errors.append(f"{where}:{n}: key {line!r} {why}; refused")
        elif line in keys:
            errors.append(f"{where}:{n}: key {line!r} is listed twice; refused")
        else:
            keys.add(line)
    return frozenset(keys)


def _context_refusal(e: gha_expr.Expr) -> gha_expr.ContextRef | None:
    """The first `github`/`env` access in `e` that could reach a runner
    command file, or None: anything but a literal `.name`, and
    `github.<command-file property>`."""
    for node in gha_expr.walk(e):
        if not isinstance(node, gha_expr.ContextRef) or node.ctx.casefold() not in GITHUB_NAMED_CONTEXTS:
            continue
        first = node.path[0] if node.path else None
        if not isinstance(first, gha_expr.Prop):
            return node
        if node.ctx.casefold() == "github" and first.name.casefold() in GITHUB_RUNNER_FILE_PROPS:
            return node
    return None


def _parsed_expressions(text: str, bare_expression: bool) -> gha_expr.Template | gha_expr.Refusal:
    """Every expression in `text`; `bare_expression` marks an `if:` value."""
    return gha_expr.parse_condition(text) if bare_expression else gha_expr.parse_template(text)


def _runner_file_refusal(text: str, parsed: gha_expr.Template | gha_expr.Refusal) -> str | None:
    """The first spelling in `text` that reaches a runner command file, or None.

    Every match of `RUNNER_FILE_TEXT_RE` counts except an output/summary name
    inside its append-only shape; so does a legacy workflow command after
    quote removal, and every `github`/`env` access in a parsed expression
    other than a literal `.name` (and `github.<command-file property>`).
    """
    appends = [m.span() for m in RUNNER_APPEND_ONLY_TARGET_RE.finditer(text)]
    for m in RUNNER_FILE_TEXT_RE.finditer(text):
        if not any(lo <= m.start() and m.end() <= hi for lo, hi in appends):
            return m.group(0)
    for cmd in shell_lex.split_commands(text):
        m = LEGACY_COMMAND_RE.search(" ".join(cmd.words))
        if m is not None:
            return m.group(0)
    if isinstance(parsed, gha_expr.Template):
        for e, (lo, hi) in zip(parsed.exprs, parsed.spans):
            if _context_refusal(e) is not None:
                return text[lo:hi]
    return None


class ShellTextPosition(enum.Enum):
    """A step position whose text the runner expands `${{ }}` into before an
    interpreter parses it: a `run:` (shell), the `with.script` of
    `actions/github-script` (JavaScript), or an action input named in
    `ACTION_SHELL_INPUTS` (a script the action hands to a shell, e.g. the
    `with.run`/`with.prepare` a VM action runs inside the guest)."""

    RUN = "run"
    GITHUB_SCRIPT = "github-script"
    ACTION_INPUT = "action-input"


def _refuse_shell_expression(
    text: str, parsed: gha_expr.Template, position: ShellTextPosition, loc: str, what: str,
    errors: list[str],
) -> None:
    """Rule (j): no `${{ }}` in a shell-text position (`position`), whatever
    context it reads. The value enters as an `env:` entry the script reads by
    name, so no value, whoever controls it, becomes syntax."""
    match position:
        case ShellTextPosition.RUN:
            read = 'and read it as "$NAME" (bash) or $env:NAME (pwsh)'
        case ShellTextPosition.GITHUB_SCRIPT:
            read = "and read it as process.env.NAME"
        case ShellTextPosition.ACTION_INPUT:
            read = (
                "forward it with the action's own env input (e.g. `with.envs`), and read it "
                'as "$NAME"'
            )
    for lo, hi in parsed.spans:
        errors.append(
            f"{loc} {what} splices {text[lo:hi]!r} into shell text — the runner expands "
            f"`${{{{ }}}}` before the interpreter parses it; pass the value through the step's "
            f"`env:` {read}; refused"
        )


def _refuse_eval(text: str, loc: str, what: str, errors: list[str]) -> None:
    """Rule (j): no quote-removed word of `text` (here-document bodies
    included) is in `EVAL_WORDS` (case-folded): each re-parses an `env:`
    value as shell syntax."""
    for part in _shell_texts(text):
        for cmd in shell_lex.split_commands(part):
            if any(w.casefold() in EVAL_WORDS for w in cmd.words):
                errors.append(
                    f"{loc} {what} runs {' '.join(cmd.words)!r}, which names the `eval` builtin "
                    "(or pwsh `Invoke-Expression`) — it re-parses a value as shell syntax; refused"
                )


def _refuse_runner_file_text(
    text: str, parsed: gha_expr.Template | gha_expr.Refusal, loc: str, what: str,
    policy: StepPolicy, helper_ok: bool, errors: list[str],
) -> None:
    """Rule (f): the runner env file is written only by the canonical helper call.

    The call is honoured only in a step's `run:` (`helper_ok`) and must carry a
    bare allowlisted key; any other spelling of a runner command file, the
    legacy workflow commands, the helper itself, or a `GITHUB_WORKSPACE` write
    is refused.
    """
    if isinstance(parsed, gha_expr.Refusal):
        errors.append(
            f"{loc} {what} holds a `${{{{ }}}}` expression outside the expression grammar "
            f"({parsed.why}) — what it reads cannot be established; refused"
        )
    hit = _runner_file_refusal(text, parsed)
    if hit is not None:
        errors.append(
            f"{loc} {what} names {hit!r} — the runner env file is written only "
            f'through `bash "$GITHUB_WORKSPACE/.github/{GITHUB_ENV_HELPER}" KEY VALUE`, '
            "outputs/summaries only by appending to their exact variable; refused"
        )
    reads = [m.span() for m in GITHUB_WORKSPACE_READ_RE.finditer(text)]
    for m in GITHUB_WORKSPACE_MENTION_RE.finditer(text):
        if not any(lo <= m.start() and m.end() <= hi for lo, hi in reads):
            errors.append(
                f"{loc} {what} names {m.group(0)!r} other than as a plain read "
                "`$GITHUB_WORKSPACE` — it roots the env helper and requirements paths, "
                "so it is never assigned or overridden; refused"
            )
            break
    calls = list(GITHUB_ENV_HELPER_CALL_RE.finditer(text)) if helper_ok else []
    for mention in GITHUB_ENV_HELPER_MENTION_RE.finditer(text):
        if not any(c.start() <= mention.start() < c.end() for c in calls):
            errors.append(
                f"{loc} {what} references {GITHUB_ENV_HELPER} outside its one canonical call "
                f'`bash "$GITHUB_WORKSPACE/.github/{GITHUB_ENV_HELPER}" KEY VALUE` with a bare '
                "literal KEY in a step's run:; refused"
            )
            break
    for c in calls:
        key = c.group("key")
        if key not in policy.env_allowlist:
            errors.append(
                f"{loc} {what} writes env key {key!r}, which is not in "
                "ci/github-env-allowlist.txt; refused"
            )


def _pip_install_refusal(args: list[str]) -> str | None:
    """Why the `pip install` arguments `args` miss the hash-checked shape, or
    None when every argument is one the canonical install carries."""
    require_hashes = only_binary_all = False
    requirement_files = 0
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a == "--require-hashes":
            require_hashes = True
        elif a == "--only-binary=:all:":
            only_binary_all = True
        elif a == "--only-binary" and nxt == ":all:":
            only_binary_all = True
            i += 1
        elif a in ("-r", "--requirement") and nxt is not None:
            if nxt != PIP_REQUIREMENTS_ARG:
                return f"requirements file {nxt!r} is not {PIP_REQUIREMENTS_ARG!r}"
            requirement_files += 1
            i += 1
        elif a != "--isolated":
            return f"argument {a!r} is outside the hash-checked shape"
        i += 1
    if requirement_files > 1:
        return f"it names -r/--requirement {requirement_files} times, not exactly once"
    if not (require_hashes and only_binary_all and requirement_files):
        return f"it lacks --require-hashes, --only-binary :all:, or -r {PIP_REQUIREMENTS_ARG}"
    return None


@dataclass(frozen=True)
class PipInvocation:
    """One shell command that runs pip, split at the pip token: the leading
    `NAME=value` assignments, the words up to and including pip (the
    interpreter and its flags), and pip's own arguments."""

    env_prefix: tuple[str, ...]
    interpreter: tuple[str, ...]
    args: tuple[str, ...]


def _parse_pip_invocation(tokens: list[str]) -> PipInvocation | None:
    """`tokens` as a pip invocation, or None when no word is pip."""
    at = next((i for i, t in enumerate(tokens) if PIP_TOKEN_RE.fullmatch(t)), None)
    if at is None:
        return None
    lead = 0
    while lead < at and SHELL_ASSIGNMENT_RE.match(tokens[lead]):
        lead += 1
    return PipInvocation(tuple(tokens[:lead]), tuple(tokens[lead : at + 1]), tuple(tokens[at + 1 :]))


def _canonical_pip() -> PipInvocation:
    """`CANONICAL_PIP_INSTALL` as a `PipInvocation`, lexed as the shell does."""
    cmds = shell_lex.split_commands(CANONICAL_PIP_INSTALL)
    inv = _parse_pip_invocation(cmds[0].words) if len(cmds) == 1 else None
    if inv is None:
        raise RuntimeError("CANONICAL_PIP_INSTALL is not one command naming pip")
    return inv


def _pip_invocation_refusal(inv: PipInvocation) -> str | None:
    """Why `inv` is not the canonical install nor a read-only query, or None."""
    canon = _canonical_pip()
    if not inv.args or inv.args[0].casefold() != "install":
        if len(inv.args) <= 1 and (not inv.args or inv.args[0] in PIP_READ_ONLY_COMMANDS):
            return None
        return f"pip subcommand {' '.join(inv.args)!r} is neither install nor a read-only query"
    why = _pip_install_refusal(list(inv.args[1:]))
    if why is not None:
        return why
    if inv.interpreter != canon.interpreter:
        return f"pip runs as {' '.join(inv.interpreter)!r}, not {' '.join(canon.interpreter)!r}"
    if inv.env_prefix != canon.env_prefix:
        return (
            f"its environment prefix {' '.join(inv.env_prefix)!r} is not "
            f"{' '.join(canon.env_prefix)!r} — config files and PIP_* would steer the install"
        )
    if inv.args != canon.args:
        return f"its arguments are not exactly {' '.join(canon.args)!r}"
    return None


def _shell_texts(text: str) -> list[str]:
    """`text` and every here-document body in it, nested bodies included
    (to `STRING_SCALAR_DEPTH_LIMIT` levels; each is strictly shorter)."""
    out, level = [text], [text]
    for _ in range(STRING_SCALAR_DEPTH_LIMIT):
        level = [body for t in level for body in shell_lex.heredoc_bodies(t)]
        if not level:
            break
        out.extend(level)
    return out


def _refuse_unhashed_pip(text: str, loc: str, what: str, errors: list[str]) -> None:
    """Rule (g): pip installs only as the one canonical, env-isolated command.

    `CANONICAL_PIP_INSTALL` is the only install: `PIP_CONFIG_FILE=/dev/null`
    and `--isolated` cut off every config file and `PIP_*` variable, and
    `--require-hashes --only-binary :all: -r <requirements>` hash-checks
    every byte with no build backend. Outside that exact text, a `PIP_*`
    name, a pip config file, or an installer outside pip's hash checking is
    refused. Every command of the text, and of each here-document body
    (lexed as shell too, since a body may be fed to one), is judged on its
    quote-removed words (`shell_lex`), so `p""ip` is `pip`: a command with
    a word naming pip is parsed as a `PipInvocation` and compared with the
    canonical one.
    """
    rest = CANONICAL_PIP_INSTALL_RE.sub(" ", text)
    for rx, why in (
        (PIP_ENV_NAME_RE, "sets or names a pip environment variable, which steers what pip installs"),
        (PIP_CONFIG_FILE_RE, "names a pip config file, which steers what pip installs"),
        (UNHASHED_INSTALLER_RE, "runs an installer outside pip's hash checking"),
    ):
        m = rx.search(rest)
        if m is not None:
            errors.append(
                f"{loc} {what} {why} ({m.group(0)!r}) — pip installs only as "
                f"`{CANONICAL_PIP_INSTALL}`; refused"
            )
    for part in _shell_texts(text):
        for cmd in shell_lex.split_commands(part):
            tokens = cmd.words
            if not any(PIP_MENTION_RE.search(t) for t in tokens):
                continue
            shown = " ".join(tokens)
            inv = _parse_pip_invocation(tokens)
            if inv is None:
                if any("install" in t.casefold() for t in tokens):
                    errors.append(
                        f"{loc} {what} mentions pip and install in {shown!r} outside the "
                        "hash-checked shape; refused"
                    )
                continue
            why = _pip_invocation_refusal(inv)
            if why is not None:
                errors.append(
                    f"{loc} {what} runs {shown!r}: {why} — pip installs only as "
                    f"`{CANONICAL_PIP_INSTALL}`; refused"
                )


def _brace_alternatives(word: str) -> list[str] | None:
    """`word` after bash brace expansion: every `{a,b}` expanded, nested
    ones included, and every `{x..y}` sequence (digits or letters, never `.`
    or `/`) taken as the glob `*`. None past `BRACE_ALTERNATIVES_LIMIT`."""
    todo, done = [word], []
    while todo:
        w = todo.pop()
        found = None
        start = w.find("{")
        while start >= 0 and found is None:
            depth, parts, at = 0, [], start + 1
            for j in range(start + 1, len(w)):
                c = w[j]
                if c == "{":
                    depth += 1
                elif c == "}" and depth:
                    depth -= 1
                elif c == "," and not depth:
                    parts.append(w[at:j])
                    at = j + 1
                elif c == "}":
                    parts.append(w[at:j])
                    if len(parts) > 1:
                        found = (start, j + 1, parts)
                    elif ".." in parts[0]:
                        found = (start, j + 1, ["*"])
                    break
            if found is None:
                start = w.find("{", start + 1)
        if found is None:
            done.append(w)
        else:
            lo, hi, alts = found
            todo.extend(w[:lo] + a + w[hi:] for a in alts)
        if len(done) + len(todo) > BRACE_ALTERNATIVES_LIMIT:
            return None
    return done


def _protected_word(word: str) -> bool:
    """Whether `word` (quote-removed) could name `.github/ci/**` or the
    `.github` directory holding it: after brace expansion, some path
    component matches `.github` (as a glob, when it is one — a shell glob
    reaches a dot name only from a literal leading `.`) and is last or
    followed by one matching `ci`. Any root is ignored — a variable or
    spliced expression before it could be the workspace. A word whose brace
    expansion is too large to enumerate is taken to name it."""
    for w in {word, word.rsplit("=", 1)[-1]}:
        alternatives = _brace_alternatives(w)
        if alternatives is None:
            return True
        for alt in alternatives:
            parts = posixpath.normpath(alt.casefold()).split("/")
            for i, part in enumerate(parts):
                if part.startswith(".") and fnmatch.fnmatchcase(".github", part) and (
                    i + 1 == len(parts) or fnmatch.fnmatchcase("ci", parts[i + 1])
                ):
                    return True
    return False


@dataclass(frozen=True)
class CommandVerb:
    """A simple command resolved past its assignments and wrappers: the
    command word (None for none), its arguments, and whether an `xargs`
    in front hands it further arguments no check sees."""

    verb: str | None
    args: list[str]
    via_xargs: bool


def _command_verb(words: list[str]) -> CommandVerb | str:
    """`words` resolved to the command they run, or why that cannot be
    established: every wrapper's flags are consumed by its `WrapperSpec`,
    and a flag outside it is refused (`env -S` splits a string into a
    command no check sees; `env -u python3 cp` is `cp`, not `python3`)."""
    i, n, via_xargs = 0, len(words), False
    while i < n:
        w = words[i]
        if SHELL_ASSIGNMENT_RE.match(w):
            i += 1
            continue
        base = posixpath.basename(w)
        spec = COMMAND_WRAPPERS.get(base)
        if spec is None:
            break
        via_xargs = via_xargs or base == "xargs"
        i += 1
        while i < n:
            a = words[i]
            if a == "--":
                i += 1
                break
            if spec.assignments and SHELL_ASSIGNMENT_RE.match(a):
                i += 1
                continue
            if not a.startswith("-") or (a == "-" and a not in spec.bare):
                break
            flag = a.split("=", 1)[0] if a.startswith("--") else a
            if a in spec.bare or (a.startswith("--") and "=" in a and flag in spec.bare | spec.valued):
                i += 1
            elif a in spec.valued:
                if i + 1 >= n:
                    return f"`{base} {a}` lacks its argument"
                i += 2
            elif spec.numeric_flag and a[1:].isdigit():
                i += 1
            else:
                return f"`{base}` flag {a!r} is outside the flags this check reads"
        if spec.operands:
            if i + spec.operands > n:
                return f"`{base}` lacks its operand"
            i += spec.operands
    if i >= n:
        return CommandVerb(None, [], via_xargs)
    return CommandVerb(words[i], words[i + 1 :], via_xargs)


def _shell_program(args: list[str]) -> tuple[str, str] | str | None:
    """Where a shell whose argv is `args` reads its commands: `("c", text)`
    for `-c text`, `("script", path)` for a script operand, None for
    standard input, or why its argv is outside the closed set."""
    i, c = 0, False
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a in SHELL_LONG_FLAGS:
            i += 1
            continue
        if SHELL_LETTER_FLAG_RE.fullmatch(a):
            if "c" in a:
                if a.startswith("+"):
                    return f"shell flag {a!r}"
                c = True
            i += 1
            for _ in range(a.count("o")):
                if i >= len(args) or args[i] not in SHELL_O_OPTIONS:
                    return f"shell `-o` without a named option in {sorted(SHELL_O_OPTIONS)}"
                i += 1
            continue
        if a.startswith(("-", "+")):
            return f"shell flag {a!r} is outside {{-e -u -x -v -c -o <opt> --noprofile --norc}}"
        break
    if i >= len(args):
        return "shell `-c` without its command text" if c else None
    return ("c" if c else "script", args[i])


def _protected_tree_refusal(text: str, depth: int = 0) -> str | None:
    """The first write into `.github/ci/**` in shell `text`, or None.

    The tree may be executed (`.github/ci/x.sh`, `source`), or read by a
    `PROTECTED_TREE_READERS` command; a redirect into it and any other
    command naming it are refused. A command whose wrapped verb cannot be
    established is refused, as is `xargs` running anything but a reader. A
    shell must read its commands from `-c <text>` (scanned in turn) or a
    script operand: a shell fed a here-document, a here-string, or standard
    input — save `cat <file> | sh` over a literal file outside the tree — is
    refused, since its commands are unseen."""
    if depth > STRING_SCALAR_DEPTH_LIMIT:
        return "shell -c nesting too deep"
    for cmd in shell_lex.split_commands(text):
        for target in cmd.writes:
            if _protected_word(target):
                return f"redirect into {target!r}"
        resolved = _command_verb(cmd.words)
        if isinstance(resolved, str):
            return f"{resolved} — the command it runs cannot be established"
        verb, args = resolved.verb, resolved.args
        if verb is None:
            continue
        base = posixpath.basename(verb)
        if resolved.via_xargs and base not in XARGS_READERS:
            return f"xargs runs {base!r} with arguments read from standard input (unseen)"
        if _protected_word(verb):
            continue
        if base in SHELLS:
            if cmd.heredoc:
                return f"{base} fed a here-document (its commands are unseen)"
            if cmd.herestring:
                return f"{base} fed a here-string (its commands are unseen)"
            program = _shell_program(args)
            if isinstance(program, str):
                return program
            if program is None:
                src = cmd.pipe_source
                if not (
                    src is not None and len(src) == 2 and src[0] == PIPE_TO_SHELL_SOURCE
                    and not src[1].startswith("-") and not _protected_word(src[1])
                ):
                    return f"{base} reads its commands from standard input (unseen)"
            elif program[0] == "c":
                inner = _protected_tree_refusal(program[1], depth + 1)
                if inner is not None:
                    return inner
        if base in PROTECTED_TREE_READERS:
            continue
        hit = next((a for a in args if _protected_word(a)), None)
        if hit is not None:
            return f"{base} {hit!r}"
    return None


def _string_scalars(node: object, loc: str, errors: list[str]) -> list[tuple[str, str, bool]]:
    """Every string key and value under `node`, as (label, text, is_if) triples.

    A key is scanned as written, `key:`, so a rule over `name:` sees it. The
    label names the path (`run:` for a top-level key, else `with.x`,
    `env.X`, `strategy.matrix.os[0]`); `is_if` marks an `if:` value, a bare
    expression. Nesting past `STRING_SCALAR_DEPTH_LIMIT` is refused.
    """
    out: list[tuple[str, str, bool]] = []
    stack: list[tuple[str, object, int, bool]] = [("", node, 0, False)]
    while stack:
        path, value, depth, is_if = stack.pop()
        if isinstance(value, str):
            out.append((path if "." in path or "[" in path else f"{path}:", value, is_if))
        elif isinstance(value, (dict, list)):
            if depth >= STRING_SCALAR_DEPTH_LIMIT:
                errors.append(
                    f"{loc} {path or 'document'} nests deeper than {STRING_SCALAR_DEPTH_LIMIT} — "
                    "its strings cannot all be scanned; refused"
                )
                continue
            items = (
                [(f"{path}.{k}" if path else str(k), k, v) for k, v in value.items()]
                if isinstance(value, dict)
                else [(f"{path}[{n}]", None, v) for n, v in enumerate(value)]
            )
            for child, key, v in reversed(items):
                if isinstance(key, str):
                    stack.append((child, f"{key}:", depth + 1, False))
                stack.append((child, v, depth + 1, key == "if"))
    return out


def _audit_text(
    text: str, loc: str, what: str, policy: StepPolicy, errors: list[str],
    helper_ok: bool = False, bare_expression: bool = False, is_run: bool = False,
) -> None:
    """Rules (c), (f), (g) over one string scalar outside the composite; a
    step's `run:` (`is_run`) is also shell text for rule (j) and the
    shadowing and protected-tree rules."""
    parsed = _parsed_expressions(text, bare_expression)
    _refuse_wiring_text(text, loc, what, errors)
    _refuse_runner_file_text(text, parsed, loc, what, policy, helper_ok, errors)
    _refuse_unhashed_pip(text, loc, what, errors)
    if not is_run:
        return
    _refuse_eval(text, loc, what, errors)
    if isinstance(parsed, gha_expr.Refusal):
        return
    _refuse_shell_expression(text, parsed, ShellTextPosition.RUN, loc, what, errors)
    shell = text
    for lo, hi in reversed(parsed.spans):
        shell = shell[:lo] + "__GHA_EXPR__" + shell[hi:]
    m = SHELL_SHADOWING_RE.search(shell_lex.without_heredoc_bodies(shell))
    if m is not None:
        errors.append(
            f"{loc} {what} defines a shell function or alias ({m.group(0).strip()!r}) — it "
            "could shadow a command every check matches by name; refused"
        )
    hit = _protected_tree_refusal(shell) if policy.workspace is Workspace.CHECKOUT else None
    if hit is not None:
        errors.append(
            f"{loc} {what} writes into {PROTECTED_TREE}/ ({hit}) — the verifier, its "
            "helper, and the hashed requirements are only executed or read; refused"
        )


def _audit_scalars(node: object, loc: str, policy: StepPolicy, errors: list[str], step: bool) -> None:
    """The text rules over every string scalar of `node`.

    The helper call and the shell-text rules apply to a step's own `run:`
    (`step`).
    """
    for label, text, is_if in _string_scalars(node, loc, errors):
        is_run = step and label == "run:"
        _audit_text(text, loc, label, policy, errors, is_run, is_if, is_run)


def _refuse_unpinned_uses(st: Step, loc: str, errors: list[str]) -> None:
    """Rule (e): a third-party `uses:` names its content, never a movable ref."""
    if "uses" not in st.raw:
        return
    uses = st.uses
    if uses is None:
        _refuse_shape(loc, "uses:", "a string", st.raw["uses"], errors)
        return
    if uses.startswith("./") or PINNED_REMOTE_USES_RE.match(uses) or PINNED_DOCKER_USES_RE.match(uses):
        return
    errors.append(
        f"{loc} uses {uses!r}, which is not pinned by content — a third-party action "
        "is `owner/repo[/path]@<40-hex commit sha>` (tag in a trailing comment), a "
        "docker image `docker://image@sha256:<digest>`; refused"
    )


def _refuse_unpinned_image(image: object, loc: str, errors: list[str]) -> None:
    """Rule (e) for a job `container:`/`services:` image."""
    if not isinstance(image, str):
        _refuse_shape(loc, "image", "a string", image, errors)
    elif not PINNED_IMAGE_RE.match(image):
        errors.append(
            f"{loc} image {image!r} is not pinned by sha256 digest (`image@sha256:<digest>`); refused"
        )


def _refuse_env_keys(env: dict, loc: str, errors: list[str]) -> None:
    """Rule (b) over the keys; their text is scanned with every other scalar."""
    for key in sorted(_env_keys_folded(env) & RUSTC_WIRING_ENV_KEYS):
        errors.append(f"{loc} env sets {key!r} — no job wraps or replaces rustc; refused")


def _refuse_wiring_text(text: str, loc: str, what: str, errors: list[str]) -> None:
    """Rule (c): free text that names any rustc wrapper or replacement key or
    cargo's `rustc-wrapper` spelling — or that
    assembles its target from a GitHub Actions expression function instead of
    naming it literally, which would otherwise dodge the scan above."""
    m = RUSTC_WIRING_TEXT_RE.search(text)
    if m:
        errors.append(
            f"{loc} {what} writes {RUSTC_WRAPPER_VAR}/rustc-wrapper-shaped wiring "
            f"({m.group(0)!r}: inline env, export, $GITHUB_ENV, `cargo --config`, or a "
            "cargo config file) — no job wraps or replaces rustc; refused"
        )
    expr_error = strict_yaml.refuse_expression_assembly(text, f"{loc} {what}")
    if expr_error:
        errors.append(expr_error)


def _audit_defaults(container: dict, loc: str, repo_top: str, errors: list[str]) -> None:
    """Shape of `defaults.run.shell` and `defaults.run.working-directory` at
    workflow or job scope.

    The shell wraps every `run:` step, so its text is scanned with the scope's
    other scalars; a working directory is refused as a step's is
    (`_refuse_working_directory`); a shape this check cannot read is refused.
    """
    if "defaults" not in container:
        return
    d = container["defaults"]
    if not isinstance(d, dict):
        _refuse_shape(loc, "defaults:", "a mapping", d, errors)
        return
    if "run" not in d:
        return
    r = d["run"]
    if not isinstance(r, dict):
        _refuse_shape(loc, "defaults.run:", "a mapping", r, errors)
        return
    if "shell" in r:
        _refuse_step_shell(r["shell"], loc, "defaults.run.shell", errors)
    _refuse_working_directory(r, loc, "defaults.run.working-directory", repo_top, errors)


def _refuse_step_shell(shell: object, loc: str, what: str, errors: list[str]) -> None:
    """A `shell:` names one of `STEP_SHELLS`, bare: GitHub then runs the
    step's script file with that interpreter's fixed argv. Any other value
    is a command template (`bash -c '<cmd>; bash {0}'`, `python {0}`, `sh`)
    whose program this check cannot read as the step's `run:`."""
    if not isinstance(shell, str):
        _refuse_shape(loc, what, "a string", shell, errors)
    elif shell not in STEP_SHELLS:
        errors.append(
            f"{loc} {what} is {shell!r} — a shell: is one of {sorted(STEP_SHELLS)}, bare; a "
            "command template runs a program the run: checks never see; refused"
        )


def _uses_repo(st: Step, owner_repo: str) -> bool:
    """Whether `st` runs the remote action `owner_repo` (case-folded), at any
    ref or subpath. A name ban is hygiene, not a trust boundary: a fork under
    another owner passes it, and check 7's SHA pin is what bounds that."""
    return uses_action(st.uses, owner_repo)


# Under these triggers `github.ref == DEFAULT_BRANCH_REF` holds only for a run
# of the default branch's own code (a push to it, the schedule, a dispatch by a
# writer); a pull request, merge group, or release run carries its own ref and
# so skips a main-only save. Under any other trigger (`pull_request_target`,
# `workflow_run`, `issue_comment`, ...) `github.ref` is the default branch while
# the run handles content no push to it made: a main-only save there writes the
# cache scope every `main` and release run restores from. Check 6 refuses it.
CACHE_SAVE_TRIGGERS: frozenset[str] = frozenset(
    {"push", "pull_request", "merge_group", "schedule", "workflow_dispatch", "release"}
)
# The events whose runs a cache exists to speed up. The store is one LRU under
# the 10 GB cap, so a save from a job that never runs on one of these (a
# push-only or post-merge job, a scheduled or manual one) evicts entries the
# pull-request and merge-queue runs read on every run. Check 6 refuses a cache
# save in a job it cannot prove runs on one of them.
CACHE_SERVED_EVENTS: frozenset[str] = frozenset({"pull_request", "merge_group"})
# Job-level status functions that start a job whatever its needs concluded;
# `success()` is the implicit default and keeps the needs in force.
_NEEDS_BYPASS_CALLS: frozenset[str] = frozenset({"always", "failure", "cancelled"})
_STATUS_CALLS: frozenset[str] = _NEEDS_BYPASS_CALLS | {"success"}
# A local composite step skipped unless the caller passes `"true"`: the one
# `if:` shape `_reaches_cache_save` evaluates against the calling step's `with:`.
_INPUT_TRUE_IF_RE = re.compile(r"inputs\.(?P<input>[A-Za-z0-9_-]+) == 'true'\Z")
def _main_conjunct(raw: object) -> str | None:
    """Why the `if:` `raw` does not skip its step off `main` — it must
    conjoin `github.ref == DEFAULT_BRANCH_REF` at its top level — or None."""
    if raw is None:
        return "has no `if:`"
    e = _one_condition(raw)
    if isinstance(e, str):
        return f"`if:` {e}"
    if any(_ref_compare(c, "==", DEFAULT_BRANCH_REF) == ("github", "ref") for c in _flatten(e, "&&")):
        return None
    return f"`if:` {raw!r} does not conjoin `github.ref == '{DEFAULT_BRANCH_REF}'` at its top level"


def _refuse_cache_save(st: Step, loc: str, errors: list[str]) -> None:
    """Rule (a): a step running a `CACHE_WRITERS` action saves only on
    `main`. Left to its defaults, such an action saves from every ref, and a
    cache saved off `main` no later run reads while it evicts `main`'s."""
    row = cache_keys.cache_writer(st.uses)
    if row is None:
        return
    if isinstance(row, str):
        errors.append(f"{loc} {row}; refused")
        return
    w = st.raw.get("with")
    for key, want in row.inputs:
        got = w.get(key) if isinstance(w, dict) else None
        if got != want:
            must = "absent" if want is None else f"exactly {want!r}"
            goal = "no ref writes the cache" if want == cache_keys.VM_CACHE_OFF else "only main writes the cache"
            errors.append(f"{loc} uses {row.name} with {key} {got!r} — it must be {must}, so {goal}; refused")
    why = _main_conjunct(st.raw.get("if")) if row.main_if else None
    if why is not None:
        errors.append(f"{loc} uses {row.name}, which saves a cache, but its {why}, so only main writes the cache; refused")


def _reaches_cache_save(st: Step, actions: LocalActions, depth: int = 0) -> bool:
    """`st` runs a `CACHE_WRITERS` action that saves on `main`, itself or
    through the local composites it reaches (a chain past
    `LOCAL_ACTION_DEPTH_LIMIT` is refused on its own). A composite step whose
    `if:` is exactly `inputs.<name> == 'true'` is skipped only when `st`
    passes `<name>` as a string other than `"true"`; any other `if:` is
    assumed to run."""
    row = cache_keys.cache_writer(st.uses)
    if isinstance(row, cache_keys.CacheWriter) and row.saves:
        return True
    local = actions.lookup(st.uses)
    if local is None or depth >= LOCAL_ACTION_DEPTH_LIMIT:
        return False
    with_ = st.raw.get("with")
    return any(
        _reaches_cache_save(s, actions, depth + 1) for s in local.steps if not _skipped_by_caller(s, with_)
    )


def _skipped_by_caller(inner: Step, with_: object) -> bool:
    """The composite step `inner` never runs under the caller's `with_`."""
    cond = inner.raw.get("if")
    m = _INPUT_TRUE_IF_RE.match(cond) if isinstance(cond, str) else None
    if m is None or not isinstance(with_, dict):
        return False
    passed = with_.get(m["input"])
    return isinstance(passed, str) and passed != "true"


def _kleene_not(v: bool | None) -> bool | None:
    return None if v is None else not v


def _kleene(op: str, left: bool | None, right: bool | None) -> bool | None:
    """`&&` / `||` over true, false and unknown (None)."""
    absorbing = op == "||"
    if left is absorbing or right is absorbing:
        return absorbing
    if left is None or right is None:
        return None
    return not absorbing


def _calls(e: gha_expr.Expr) -> set[str]:
    """The case-folded names of every function `e` calls, at any depth."""
    if isinstance(e, gha_expr.Call):
        return {e.name.casefold()}.union(*(_calls(a) for a in e.args))
    if isinstance(e, gha_expr.Unary):
        return _calls(e.operand)
    if isinstance(e, gha_expr.Binary):
        return _calls(e.left) | _calls(e.right)
    return set()


def _job_if_holds(e: gha_expr.Expr, event: str, wf: Workflow) -> bool | None:
    """Whether the job `if:` expression `e` holds on an `event` run: True,
    False, or None when it depends on what the run's changes are. Resolved:
    `github.event_name`, a phase output of the `changes` job (only while that
    output is exactly its `PHASE_OUTPUTS` text), boolean literals, `!`, `&&`,
    `||` and the status functions (`always()` holds; the others are unknown).
    Unknown: a declared non-phase `changes` output compared to a string.
    Anything else raises `_Unevaluable`, so the save is refused."""
    if isinstance(e, gha_expr.Literal) and isinstance(e.value, bool):
        return e.value
    if isinstance(e, gha_expr.Call) and not e.args and e.name.casefold() in _STATUS_CALLS:
        return True if e.name.casefold() == "always" else None
    if isinstance(e, gha_expr.Unary) and e.op == "!":
        return _kleene_not(_job_if_holds(e.operand, event, wf))
    if isinstance(e, gha_expr.Binary) and e.op in ("&&", "||"):
        return _kleene(e.op, _job_if_holds(e.left, event, wf), _job_if_holds(e.right, event, wf))
    if (
        isinstance(e, gha_expr.Binary)
        and e.op in ("==", "!=")
        and isinstance(e.left, gha_expr.ContextRef)
        and isinstance(e.right, gha_expr.Literal)
        and e.right.is_string
        and all(isinstance(s, gha_expr.Prop) for s in e.left.path)
    ):
        path = (e.left.ctx.casefold(), *(s.name.casefold() for s in e.left.path))  # type: ignore[union-attr]
        value = _job_context_value(path, event, wf)
        if value is None:
            return None
        return (value.casefold() == str(e.right.value).casefold()) == (e.op == "==")
    raise _Unevaluable(f"`{_render(e)}` is outside what this check evaluates")


def _job_context_value(path: tuple[str, ...], event: str, wf: Workflow) -> str | None:
    """The value a job `if:` reads at `path` on an `event` run, or None when
    it depends on the run's changes; raises `_Unevaluable` otherwise."""
    if path == ("github", "event_name"):
        return event
    if len(path) == 4 and path[:3] == ("needs", CLASSIFIER_JOB, "outputs"):
        changes = wf.job(CLASSIFIER_JOB)
        outputs = changes.raw.get("outputs") if changes is not None else None
        declared = outputs.get(path[3]) if isinstance(outputs, dict) else None
        if declared is None:
            raise _Unevaluable(f"reads `changes` output {path[3]!r}, which the workflow's `changes` job does not declare")
        if path[3] not in PHASE_EXCLUDES:
            return None
        if declared != PHASE_OUTPUTS[path[3]]:
            raise _Unevaluable(f"reads phase output {path[3]!r}, whose `changes` text is not {PHASE_OUTPUTS[path[3]]!r}")
        return "false" if event in PHASE_EXCLUDES[path[3]] else "true"
    raise _Unevaluable(f"reads `{'.'.join(path)}`, which this check does not resolve")


def _job_may_run(wf: Workflow, job: WorkflowJob, event: str, seen: tuple[str, ...] = ()) -> bool:
    """Whether `job` can start on an `event` run of `wf`: its `if:` may hold
    and, unless that `if:` calls a status function that ignores the needs,
    every job it needs may run too (a skipped need skips it). Raises
    `_Unevaluable` when that cannot be decided."""
    if job.job_id in seen:
        raise _Unevaluable(f"`needs:` cycles through {job.job_id!r}")
    raw = job.raw.get("if")
    bypass = False
    if isinstance(raw, bool):
        if not raw:
            return False
    elif raw is not None:
        e = _one_condition(raw)
        if isinstance(e, str):
            raise _Unevaluable(f"job {job.job_id!r} `if:` {e}")
        try:
            holds = _job_if_holds(e, event, wf)
        except _Unevaluable as exc:
            raise _Unevaluable(f"job {job.job_id!r} `if:` {raw!r}: {exc}") from None
        if holds is False:
            return False
        bypass = bool(_calls(e) & _NEEDS_BYPASS_CALLS)
    if bypass:
        return True
    for need in job.needs:
        dep = wf.job(need)
        if dep is None:
            raise _Unevaluable(f"job {job.job_id!r} needs {need!r}, which the workflow does not define")
        if not _job_may_run(wf, dep, event, (*seen, job.job_id)):
            return False
    return True


def _off_cache_path(wf: Workflow, job: WorkflowJob, triggers: set[str] | None) -> str | None:
    """Why a cache save in `job` would not serve a `CACHE_SERVED_EVENTS` run,
    or None when the job provably may run on one. Fails closed: an
    unrecognised `on:` or a job condition this check cannot evaluate is a
    reason."""
    if triggers is None:
        return "the workflow's `on:` is unrecognised"
    served = sorted(triggers & CACHE_SERVED_EVENTS)
    if not served:
        return f"the workflow runs only on {', '.join(sorted(triggers))}"
    try:
        if any(_job_may_run(wf, job, event) for event in served):
            return None
    except _Unevaluable as exc:
        return f"whether the job runs on {' or '.join(served)} cannot be decided ({exc})"
    return f"the job runs on neither {' nor '.join(served)} (its `if:` or a job it needs excludes them)"


def _audit_step(st: Step, loc: str, policy: StepPolicy, errors: list[str]) -> None:
    """Rules (a)/(b)/(c)/(e)/(f)/(g)/(j) for one step."""
    _refuse_unpinned_uses(st, loc, errors)
    _refuse_cache_save(st, loc, errors)
    if _uses_repo(st, RAW_MOLD_ACTION_REPO):
        errors.append(
            f"{loc} runs the raw {RAW_MOLD_ACTION_REPO} action directly — use "
            f"{MOLD_COMPOSITE_USES} instead, which verifies the release digest"
        )
    _refuse_env_keys(_scoped_env(st.raw, f"{loc} env", errors), loc, errors)
    if "run" in st.raw and not isinstance(st.raw["run"], str):
        _refuse_shape(loc, "run:", "a string", st.raw["run"], errors)
    if "shell" in st.raw:
        _refuse_step_shell(st.raw["shell"], loc, "shell:", errors)
    _refuse_working_directory(st.raw, loc, "working-directory:", policy.repo_top, errors)
    if "with" in st.raw and not isinstance(st.raw["with"], dict):
        _refuse_shape(loc, "with:", "a mapping", st.raw["with"], errors)
    _audit_scalars(st.raw, loc, policy, errors, step=True)
    with_ = st.raw.get("with")
    if st.uses is None or not isinstance(with_, dict):
        return
    for key, value in with_.items():
        position = _action_input_position(st, key)
        if position is None:
            continue
        what = f"with.{key}"
        if not isinstance(value, str):
            _refuse_shape(loc, f"{what}:", "a string", value, errors)
            continue
        if position is ShellTextPosition.ACTION_INPUT:
            _refuse_eval(value, loc, what, errors)
        parsed = _parsed_expressions(value, bare_expression=False)
        if isinstance(parsed, gha_expr.Template):
            _refuse_shell_expression(value, parsed, position, loc, what, errors)


def _action_input_position(st: Step, key: object) -> ShellTextPosition | None:
    """The shell-text position `with.<key>` of `st` is, or None: the
    `script` of `actions/github-script`, or any input whose case-folded name
    is in `ACTION_SHELL_INPUTS`, for every action (remote or local). The name
    set is judged without the action's identity, so a new action whose
    script input carries one of these names is covered before anyone reads
    its `action.yml`."""
    if not isinstance(key, str):
        return None
    if key.casefold() == "script" and _uses_repo(st, GITHUB_SCRIPT_REPO):
        return ShellTextPosition.GITHUB_SCRIPT
    if key.casefold() in ACTION_SHELL_INPUTS:
        return ShellTextPosition.ACTION_INPUT
    return None


# The steps a job may run up to and including its last step naming
# `.github/ci/**` (the ordering rule of check 7): each is a closed shape whose
# effect on the runner is fixed — a checkout or interpreter setup by
# content-pinned action with a closed literal `with:` and no `env:`, the canonical
# hash-checked pip install with no `env:`, or a pure run of one tool file under
# `.github/ci` (`ToolRun`) with allowlisted `env:` (`ToolEnvKey`). Any other
# step is arbitrary code (a free-form `run:`, an action, a build script) that
# may rewrite the tree or the job's environment, so it may neither name the
# tree nor precede a step that does.
PINNED_CHECKOUT_USES = frozenset({
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
})
CHECKOUT_WITH_KEYS = frozenset({"fetch-depth", "persist-credentials", "sparse-checkout", "sparse-checkout-cone-mode"})
PINNED_SETUP_PYTHON_USES = frozenset({"actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"})
SETUP_PYTHON_WITH_KEYS = frozenset({"python-version"})
# The pinned Rust toolchain action with no `with:`: its body is the
# `_LOCAL_ACTION_PINS` entry (re-read at each use, not only by check 23), and
# `rust-toolchain.toml` is a `ToolchainFile`, so the step installs one rustup
# release toolchain and runs nothing the tree supplies.
# The pinned tool installer with a closed literal `with:` — an exact
# `name@X.Y.Z` and `fallback: none` — fetches the checksum-verified prebuilt
# binary its manifest lists and never compiles a crate (a build script is
# arbitrary code that could rewrite the tree).
# The tools it may install are named: a tool's binaries land on `PATH` ahead of
# the runner's, so an unnamed tool could shadow an interpreter or a command a
# later step runs.
PINNED_INSTALL_ACTION_USES = frozenset({"taiki-e/install-action@4cef1412cce204788f482e778a0b9187f9626a29"})
INSTALL_TOOL_RE = re.compile(r"(?P<name>[a-z0-9][a-z0-9-]*)@[0-9]+\.[0-9]+\.[0-9]+")
PRE_TOOL_INSTALL_NAMES = frozenset({"cargo-deny"})
INSTALL_FALLBACK_NONE = "none"
# A `rust-toolchain.toml` the toolchain shape trusts: one `[toolchain]` table
# naming an exact release channel and plain component/target names. `path`
# (a toolchain binary from the tree) and every other key are outside it, as is
# a legacy `rust-toolchain` file rustup would read instead.
TOOLCHAIN_FILE = "rust-toolchain.toml"
LEGACY_TOOLCHAIN_FILE = "rust-toolchain"
TOOLCHAIN_FILE_KEYS = frozenset({"channel", "components", "targets"})
RELEASE_CHANNEL_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
TOOLCHAIN_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
# The keys that can turn a red step or job green: a skipped step or job, and a
# failure-ignored one, both report success (GitHub counts a skipped required
# check as passing). On a setup step a skip or an ignored failure leaves the
# tool under the runner's own interpreter and packages, or over a partial
# checkout, a state the tool is not proven to fail red on. Every site that
# vouches for a verdict reads masking through this one set.
MASKING_KEYS = frozenset({"if", "continue-on-error"})
# The keys a closed shape may carry, masking keys excepted: those are admitted
# only per `ToolRole` (`ROLE_MASKING`).
PRE_TOOL_STEP_KEYS = frozenset({"name", "id", "env", "run", "uses", "with", "timeout-minutes", "shell"})
# The job keys a tool job may carry, masking keys excepted (admitted per
# `ToolRole`). Closed: `container:`/`services:` outlive the job's steps;
# `strategy:` expands legs (and a per-leg `continue-on-error`) from a matrix
# that may be chosen at run time and renames the job's status contexts;
# `concurrency:` lets another run cancel the job; `environment:` injects
# variables and secrets the tool env allowlist never sees (admitted only as
# the literal `ADMIN_ENVIRONMENT_JOBS` entry of its own keyed job); `uses:`
# runs a reusable workflow outside this check. None is needed by a tool job.
TOOL_JOB_KEYS = frozenset({"name", "runs-on", "steps", "needs", "permissions", "outputs", "env", "defaults", "timeout-minutes"})
# A tool job runs on a GitHub-hosted Ubuntu label: a fresh virtual machine per
# job (no earlier job's writes survive into it) whose default shell is bash, the
# only shell a `ToolRun` is read as. A self-hosted runner keeps its disk across
# jobs; an expression label is chosen at run time; a Windows or macOS label
# changes the shell and path rules the tool words are read under. Digits are
# ASCII only (`\d` would admit any Unicode decimal digit).
UBUNTU_HOSTED_RUNNER_RE = re.compile(r"ubuntu-(?:latest|[0-9]+(?:\.[0-9]+)?)(?:-arm|-arm64)?")


class ToolRole(enum.Enum):
    """What a tool's run means to the checks that read its job.

    VERDICT: its exit status is a check verdict. ADVISORY: its only effect is
    a step output that a crash leaves unset, read by every consumer as the
    conservative default (`release_only` unset runs every tier). OUTPUT: it
    publishes an SSOT to later steps of its own job, a terminal job no other
    job needs, so skipping the job only withholds an action (a cancel, a
    rerun) and never a verdict.
    """

    VERDICT = "verdict"
    ADVISORY = "advisory"
    OUTPUT = "output"


Argv = tuple[str, ...]
_V, _A, _O = ToolRole.VERDICT, ToolRole.ADVISORY, ToolRole.OUTPUT
_SELF_TEST = {("-v",): _V}
# Every `.github/ci` tool a workflow step invokes: its exact argv tuples, each
# with the role that invocation carries. A tool or argv outside this table is
# refused, never defaulted; a row no workflow step invokes is refused as stale.
# Library modules (imported, never run) are absent, so invoking one is refused.
TOOL_INVOCATIONS: dict[str, dict[Argv, ToolRole]] = {
    "prose_guard.py": {(): _V},
    "e2e_shard.py": {("--plan",): _V, ("--lint",): _V},
    "release_only.py": {(): _A},
    "change_class.py": {
        ("--code", "--emit", "--sanitize", "--wasm", "--editors", "--mobile"): _A,
        ("--code",): _A,
        ("--panic-scan",): _A,
        ("--playground",): _A,
        ("--grammar",): _A,
    },
    "artifact-guard.sh": {(): _V},
    "verify-manifest.py": {(): _V},
    "test_verify_manifest.py": _SELF_TEST,
    "test_strict_yaml.py": _SELF_TEST,
    "test_change_class.py": _SELF_TEST,
    "test_android_resolution.py": _SELF_TEST,
    "test_e2e_shard.py": _SELF_TEST,
    "test_e2e_shard_cover.py": _SELF_TEST,
    "test_test_id_map.py": _SELF_TEST,
    "test_rerun_policy.py": _SELF_TEST,
    "test_nightly_green.py": _SELF_TEST,
    "test_trust_roots.py": _SELF_TEST,
    "test_local_gate.py": _SELF_TEST,
    "test_cargo_invocation.py": _SELF_TEST,
    "test_claims_table.py": _SELF_TEST,
    "test_check_required_set.py": _SELF_TEST,
    "test_ipe_fmt_check.py": _SELF_TEST,
    "test_cache_budget.py": _SELF_TEST,
    "test_supply_chain_scope.py": _SELF_TEST,
    "test_example_contract.py": _SELF_TEST,
    "supply_chain_scope.py": {(): _V},
    "rerun_policy.py": {("--lint",): _V, ("--decide",): _O, ("--proven-test-red",): _O},
    "nightly_green.py": {("--lint",): _V, ("--verdict",): _V},
    "check_required_set.py": {(): _V, ("--fetch",): _V, ("--fetch-admin",): _V},
    "manifest-lock-consistency.sh": {(): _V},
    "ci_health_surface.py": {(): _V},
    "deterministic_checks_output.py": {(): _O},
    "cache_budget.py": {(): _V, ("--prune",): _O},
}
# Maintainer-only invocations, each a tool and its leading flag (the words
# after it are the maintainer's operands): each rewrites a committed file or
# renders a body for an admin call, so no workflow step may run one.
MAINTAINER_TOOLS: frozenset[tuple[str, Argv]] = frozenset({
    ("check_required_set.py", ("--write",)),
    ("check_required_set.py", ("--render-put",)),
    ("action_metadata.py", ("--write",)),
})


def maintainer_tool(name: str, argv: Argv) -> bool:
    """Whether `name argv` is a `MAINTAINER_TOOLS` invocation."""
    return any(name == tool and argv[: len(lead)] == lead for tool, lead in MAINTAINER_TOOLS)


def tool_role(name: str, argv: Argv, table: dict[str, dict[Argv, ToolRole]] = TOOL_INVOCATIONS) -> ToolRole | None:
    """The role of running `.github/ci/<name>` with exactly `argv`, or None
    when the table lists no such invocation."""
    return table.get(name, {}).get(argv)


@dataclass(frozen=True)
class RoleMasking:
    """The masking keys a role admits on its tool step and on its job."""

    step: frozenset[str]
    job: frozenset[str]


# Exhaustive over `ToolRole` (asserted by the test suite). A VERDICT admits no
# masking key anywhere. An ADVISORY step admits `continue-on-error: true`
# (its crash leaves the output unset) but its job admits none: the job's
# outputs steer other jobs' `if:`, so skipping or failure-ignoring the job
# would skip a verdict job downstream. An OUTPUT job admits `if:` (it is
# terminal: see `ToolJob`).
ROLE_MASKING: dict[ToolRole, RoleMasking] = {
    ToolRole.VERDICT: RoleMasking(frozenset(), frozenset()),
    ToolRole.ADVISORY: RoleMasking(frozenset({"continue-on-error"}), frozenset()),
    ToolRole.OUTPUT: RoleMasking(frozenset(), frozenset({"if"})),
}


def _masking_value_admitted(key: str, value: object) -> bool:
    """Whether an admitted masking key carries an admitted value: a
    `continue-on-error` only as the literal `true` (an expression is chosen at
    run time); an `if:` as any string (GitHub reads it as an expression)."""
    if key == "continue-on-error":
        return value is True
    return key == "if" and isinstance(value, str)


@dataclass(frozen=True)
class Timeout:
    """A `timeout-minutes:` value: a positive integer literal.

    Zero, a bool, a float, a string, and a `${{ }}` expression are refused:
    each is either chosen at run time or not a budget the job can meet.
    """

    minutes: int

    @staticmethod
    def parse(value: object) -> Timeout | None:
        if type(value) is int and value > 0:
            return Timeout(value)
        return None


def _optional_timeout(raw: dict) -> Timeout | None | str:
    """The `timeout-minutes:` of `raw`: absent is None, a `Timeout`, or the
    refusal text for a present value that is not one."""
    if "timeout-minutes" not in raw:
        return None
    t = Timeout.parse(raw["timeout-minutes"])
    return t if t is not None else f"timeout-minutes: {raw['timeout-minutes']!r} is not a positive integer literal"


@dataclass(frozen=True)
class RunnerLabel:
    """A `runs-on:` that is one literal GitHub-hosted Ubuntu label
    (`UBUNTU_HOSTED_RUNNER_RE`)."""

    label: str

    @staticmethod
    def parse(value: object) -> RunnerLabel | None:
        if isinstance(value, str) and UBUNTU_HOSTED_RUNNER_RE.fullmatch(value):
            return RunnerLabel(value)
        return None
# Raw-text words: split at quotes and shell metacharacters after every `\` is
# read as `/`, so a Windows-separated path is seen as the path it names. This
# detection scan splits on every whitespace character, a superset of
# `shell_lex.BLANKS`: seeing more candidate words only ever finds more tree
# references (it fails closed); the words a tool run is read as come from
# `ToolRunText` alone.
TREE_TOKEN_SPLIT_RE = re.compile(r"[\s'\"`;&|()<>=$]+")


class Interp(enum.Enum):
    """How a `ToolRun` starts its tool: `python3 <tool>.py`, `bash <tool>.sh`,
    or `<tool>.sh` executed directly (its shebang)."""

    PYTHON3 = "python3"
    BASH = "bash"
    DIRECT = ""


TOOL_SUFFIX = {Interp.PYTHON3: ".py", Interp.BASH: ".sh", Interp.DIRECT: ".sh"}
TREE_FILE_RE = re.compile(r"\.github/ci/([A-Za-z0-9_-]+\.(?:py|sh))")
# The whole-text grammar of a tool run: plain words separated by bash's blanks
# (`shell_lex.BLANKS`), nothing else. Built from the one blank set, so the
# words this grammar sees are the words bash runs.
_TOOL_RUN_WORD = r"[A-Za-z0-9_./-]+"
_SHELL_BLANK = "[" + "".join(re.escape(c) for c in sorted(shell_lex.BLANKS)) + "]"
TOOL_RUN_TEXT_RE = re.compile(rf"{_TOOL_RUN_WORD}(?:{_SHELL_BLANK}+{_TOOL_RUN_WORD})*")
SHELL_BLANKS_RE = re.compile(rf"{_SHELL_BLANK}+")


@dataclass(frozen=True)
class TreeFile:
    """A regular file directly under `.github/ci`, present on disk (not a
    symlink); `name` is its file name."""

    name: str

    @staticmethod
    def parse(word: str, root: str) -> TreeFile | None:
        m = TREE_FILE_RE.fullmatch(word)
        if m is None:
            return None
        path = os.path.join(root, "ci", m.group(1))
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        return TreeFile(m.group(1))


@dataclass(frozen=True)
class ToolRunText:
    """A `run:` text that is one line of plain words (`TOOL_RUN_TEXT_RE`).

    Parsed once, fullmatched after `shell_lex.trim`: no quote, expansion,
    `${{ }}`, redirection, separator, here-document, or character outside
    the word set, and words split only on `shell_lex.BLANKS`, so `words`
    are exactly the words bash runs.
    """

    words: tuple[str, ...]

    @staticmethod
    def parse(run: str) -> ToolRunText | None:
        text = shell_lex.trim(run)
        if TOOL_RUN_TEXT_RE.fullmatch(text) is None:
            return None
        words = tuple(SHELL_BLANKS_RE.split(text))
        # Defence in depth: the shell lexer reads the same one command.
        cmds = shell_lex.split_commands(text)
        if len(cmds) != 1:
            return None
        cmd = cmds[0]
        if cmd.writes or cmd.heredoc or cmd.herestring or cmd.pipe_source is not None:
            return None
        if tuple(cmd.words) != words:
            return None
        return ToolRunText(words)


@dataclass(frozen=True)
class ToolRun:
    """A `run:` that is exactly one tool invocation.

    An interpreter, one `TreeFile` whose suffix fits it, and bare literal
    flags, read from a `ToolRunText`, so the shell runs exactly those words.
    """

    interp: Interp
    tool: TreeFile
    flags: tuple[str, ...]

    @staticmethod
    def parse(run: str, root: str) -> ToolRun | None:
        call = tool_call(run)
        if call is None:
            return None
        interp, word, flags = call
        tool = TreeFile.parse(word, root)
        if tool is None or not tool.name.endswith(TOOL_SUFFIX[interp]):
            return None
        return ToolRun(interp, tool, flags)


def tool_call(run: str) -> tuple[Interp, str, Argv] | None:
    """`run` read as one call of a `.github/ci` tool path, whether or not the
    file exists: its interpreter, the tool word, and the words after it; None
    when the text is not one `ToolRunText` naming such a path."""
    text = ToolRunText.parse(run)
    if text is None:
        return None
    words = text.words
    interp = {"python3": Interp.PYTHON3, "bash": Interp.BASH}.get(words[0], Interp.DIRECT)
    rest = words if interp is Interp.DIRECT else words[1:]
    if not rest or TREE_FILE_RE.fullmatch(rest[0]) is None:
        return None
    return interp, rest[0], tuple(rest[1:])


class EnvScope(enum.Enum):
    WORKFLOW = "workflow"
    JOB = "job"
    STEP = "step"


_EVERY_SCOPE = frozenset(EnvScope)
# The one allowlist of `env:` keys a tool job may carry, with the scopes each
# is admitted at: data a tool reads, never a key that steers the runner, a
# loader, or an interpreter. `CARGO_*` is workflow-wide build output styling
# for the workflow's cargo jobs; no tool runs cargo.
TOOL_ENV_ALLOWLIST: dict[str, frozenset[EnvScope]] = {
    "EVENT_NAME": _EVERY_SCOPE,
    "HEAD_REPO": _EVERY_SCOPE,
    "PR_HEAD_SHA": _EVERY_SCOPE,
    "REPO": _EVERY_SCOPE,
    "GH_TOKEN": _EVERY_SCOPE,
    "HEAD_SHA": _EVERY_SCOPE,
    # Event data one tool step reads: the merge-group queue base commit and
    # the id of the run a `workflow_run` event names.
    "MERGE_GROUP_BASE_SHA": frozenset({EnvScope.STEP}),
    "RUN_ID": frozenset({EnvScope.STEP}),
    # The run attempt whose job listing a merge-group test watcher reads, and
    # the producer context whose failed legs it classifies.
    "RUN_ATTEMPT": frozenset({EnvScope.STEP}),
    "PRODUCER": frozenset({EnvScope.STEP}),
    "CARGO_TERM_COLOR": frozenset({EnvScope.WORKFLOW}),
    "CARGO_INCREMENTAL": frozenset({EnvScope.WORKFLOW}),
}


@dataclass(frozen=True)
class ToolEnvKey:
    """An `env:` key admitted in a tool job at `scope` (`TOOL_ENV_ALLOWLIST`),
    byte-exact."""

    key: str
    scope: EnvScope

    @staticmethod
    def parse(key: object, scope: EnvScope) -> ToolEnvKey | None:
        if isinstance(key, str) and scope in TOOL_ENV_ALLOWLIST.get(key, frozenset()):
            return ToolEnvKey(key, scope)
        return None


def _unadmitted_env_keys(container: dict, scope: EnvScope) -> list[str]:
    """The `env:` keys of `container` that are not `ToolEnvKey`s at `scope`
    (an `env:` that is not a mapping is reported whole)."""
    env = container.get("env", {})
    if not isinstance(env, dict):
        return [f"<env: {type(env).__name__}>"]
    return sorted(str(k) for k in env if ToolEnvKey.parse(k, scope) is None)


def _github_component(part: str) -> bool:
    """Whether one path component could name `.github`: a glob with at least
    one literal character past its leading dot (`.*` alone is any dot name,
    most often a regular expression), case-folded, with the trailing dots and
    spaces Windows drops set aside; a `~` (a Windows short name) counts."""
    part = part.casefold().rstrip(". ") or part
    literal = re.sub(r"\[[^]]*]|[*?]", "", part)
    return "~" in part or (part.startswith(".") and len(literal) > 1 and fnmatch.fnmatchcase(".github", part))


def _names_tree(word: str) -> bool:
    """Whether `word` names a path under `.github/ci`: after brace expansion
    and with every `\\` read as `/`, a component that could name `.github`
    (`_github_component`) followed by one matching `ci`. A word whose brace
    expansion is too large to enumerate is taken to name it."""
    alternatives = _brace_alternatives(word)
    if alternatives is None:
        return True
    for alt in alternatives:
        parts = posixpath.normpath(alt.replace("\\", "/").casefold()).split("/")
        for part, nxt in zip(parts, parts[1:]):
            if _github_component(part) and fnmatch.fnmatchcase("ci", nxt):
                return True
    return False


@dataclass(frozen=True)
class WorkingDir:
    """A `working-directory:` value admitted anywhere.

    A plain path: a string of printable characters, assembled at no run
    time, with no `~` component, and no component (as written, or as
    resolved on disk through symlinks) that could name `.github`. `parse`
    returns the refusal reason instead of a `WorkingDir`; every text check
    runs before the path touches the filesystem.
    """

    path: str

    @staticmethod
    def parse(value: object, repo_top: str) -> WorkingDir | str:
        if not isinstance(value, str):
            return f"is not a string ({type(value).__name__})"
        if any(not c.isprintable() for c in value):
            return "holds a control or non-printing character"
        if "$" in value or "`" in value:
            return "is assembled at run time"
        path = value.replace("\\", "/")
        parts = posixpath.normpath(path).split("/")
        if any("~" in p for p in parts):
            return "has a `~` component (a home directory or a Windows short name)"
        if any(_github_component(p) for p in parts):
            return "has a .github component"
        top = os.path.realpath(repo_top)
        real = os.path.relpath(os.path.realpath(os.path.join(top, path)), top)
        if any(_github_component(p) for p in real.replace(os.sep, "/").split("/")):
            return "resolves on disk to a .github component"
        return WorkingDir(path)


def _refuse_working_directory(container: dict, loc: str, what: str, repo_top: str, errors: list[str]) -> None:
    """A `working-directory` naming `.github` makes a relative `ci/...` path a
    tree reference no word spells; refused at every scope, in every job."""
    if "working-directory" not in container:
        return
    why = WorkingDir.parse(container["working-directory"], repo_top)
    if isinstance(why, str):
        errors.append(
            f"{loc} {what} {container['working-directory']!r} {why} — a relative path "
            f"under it could reach {PROTECTED_TREE}/ unnamed; refused"
        )


class PreToolKind(enum.Enum):
    """Which closed setup shape a `PreToolStep` is."""

    CHECKOUT = "pinned checkout"
    SETUP_PYTHON = "pinned setup-python"
    PIP_INSTALL = "canonical pip install"
    RUST_TOOLCHAIN = "pinned Rust toolchain"
    TOOL_INSTALL = "pinned prebuilt tool install"


@dataclass(frozen=True)
class PreToolStep:
    """A closed setup step: a pinned checkout or setup-python with a literal
    `with:` and no `env:`, or the canonical pip install with no `env:`; no
    masking key, and a `Timeout` if any."""

    kind: PreToolKind
    timeout: Timeout | None


@dataclass(frozen=True)
class ToolStep:
    """A pure run of one `.github/ci` tool (`ToolRun`) with allowlisted
    `env:`, its `ToolRole`, a `Timeout` if any, and only the masking keys its
    role admits on a step (`ROLE_MASKING`), each with an admitted value."""

    run: ToolRun
    role: ToolRole
    timeout: Timeout | None
    masking: frozenset[str]


ClosedStep = PreToolStep | ToolStep


def parse_closed_step(st: Step, root: str) -> ClosedStep | None:
    """`st` as a closed shape, or None: a step whose effect on the runner is
    fixed and cannot rewrite `.github/ci/**` or steer the interpreters the
    tools run under, and whose failure cannot be masked unless its role says
    the failure carries no verdict."""
    raw = st.raw
    masking = frozenset(raw) & MASKING_KEYS
    if not set(raw) - masking <= PRE_TOOL_STEP_KEYS or raw.get("shell", "bash") != "bash":
        return None
    timeout = _optional_timeout(raw)
    if isinstance(timeout, str):
        return None
    uses, run, with_ = raw.get("uses"), raw.get("run"), raw.get("with", {})
    if not isinstance(with_, dict):
        return None
    if isinstance(uses, str) and run is None:
        if masking or "env" in raw or not _literal_with(with_):
            return None
        if uses in PINNED_CHECKOUT_USES and set(with_) <= CHECKOUT_WITH_KEYS:
            return PreToolStep(PreToolKind.CHECKOUT, timeout)
        if uses in PINNED_SETUP_PYTHON_USES and set(with_) <= SETUP_PYTHON_WITH_KEYS:
            return PreToolStep(PreToolKind.SETUP_PYTHON, timeout)
        if uses == _TOOLCHAIN_ACTION and "with" not in raw and _toolchain_closed(os.path.dirname(root)):
            return PreToolStep(PreToolKind.RUST_TOOLCHAIN, timeout)
        if uses in PINNED_INSTALL_ACTION_USES and _install_with_closed(with_):
            return PreToolStep(PreToolKind.TOOL_INSTALL, timeout)
        return None
    if isinstance(run, str) and uses is None and "with" not in raw:
        if shell_lex.trim(run) == CANONICAL_PIP_INSTALL:
            return None if masking or "env" in raw else PreToolStep(PreToolKind.PIP_INSTALL, timeout)
        tool = ToolRun.parse(run, root)
        if tool is None or _unadmitted_env_keys(raw, EnvScope.STEP):
            return None
        role = tool_role(tool.tool.name, tool.flags)
        if role is None:
            return None
        admitted = ROLE_MASKING[role].step
        if not all(k in admitted and _masking_value_admitted(k, raw[k]) for k in masking):
            return None
        return ToolStep(tool, role, timeout, masking)
    return None


def _install_with_closed(with_: dict) -> bool:
    """Whether a tool installer's `with:` is exactly one `name@X.Y.Z` of a
    `PRE_TOOL_INSTALL_NAMES` tool and `fallback: none`
    (`PINNED_INSTALL_ACTION_USES`)."""
    tool = with_.get("tool")
    m = INSTALL_TOOL_RE.fullmatch(tool) if isinstance(tool, str) else None
    return (
        set(with_) == {"tool", "fallback"}
        and with_.get("fallback") == INSTALL_FALLBACK_NONE
        and m is not None
        and m.group("name") in PRE_TOOL_INSTALL_NAMES
    )


def toolchain_file_refusal(repo: str) -> str | None:
    """Why `repo`'s toolchain files are outside the closed toolchain shape, or None."""
    if os.path.lexists(os.path.join(repo, LEGACY_TOOLCHAIN_FILE)):
        return f"a legacy `{LEGACY_TOOLCHAIN_FILE}` file exists"
    path = os.path.join(repo, TOOLCHAIN_FILE)
    if os.path.islink(path) or not os.path.isfile(path):
        return f"`{TOOLCHAIN_FILE}` is not a regular file"
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        return f"`{TOOLCHAIN_FILE}` does not parse ({e})"
    table = doc.get("toolchain")
    if set(doc) != {"toolchain"} or not isinstance(table, dict):
        return f"`{TOOLCHAIN_FILE}` holds more than one `[toolchain]` table"
    extra = sorted(set(table) - TOOLCHAIN_FILE_KEYS)
    if extra:
        return f"`{TOOLCHAIN_FILE}` [toolchain] has {extra}, outside {sorted(TOOLCHAIN_FILE_KEYS)}"
    channel = table.get("channel")
    if not isinstance(channel, str) or RELEASE_CHANNEL_RE.fullmatch(channel) is None:
        return f"`{TOOLCHAIN_FILE}` channel {channel!r} is not an exact release version"
    for key in ("components", "targets"):
        names = table.get(key, [])
        if not isinstance(names, list) or not all(isinstance(n, str) and TOOLCHAIN_NAME_RE.fullmatch(n) for n in names):
            return f"`{TOOLCHAIN_FILE}` {key} is not a list of plain names"
    return None


def _toolchain_closed(repo: str) -> bool:
    """Whether the pinned toolchain action is its pinned body and `repo`'s
    toolchain file is closed (`toolchain_file_refusal`)."""
    scratch: list[str] = []
    _check_local_action_pin(_TOOLCHAIN_ACTION, repo, scratch)
    return not scratch and toolchain_file_refusal(repo) is None


# The one expression a closed `with:` admits: a checkout `fetch-depth` chosen
# between two digit literals by the event name alone. Every value it can take
# is a literal depth, so the input stays fixed per event.
EVENT_KEYED_DEPTH_RE = re.compile(
    r"\$\{\{ github\.event_name == '[a-z_]+' && '[0-9]+' \|\| '[0-9]+' \}\}"
)


def _literal_with(with_: dict) -> bool:
    """Whether every `with:` entry of a closed shape is a string key with a
    literal scalar value: a bool, a number, or a string holding no `${{`
    (an expression would choose the input at run time) — save a
    `fetch-depth` of exactly `EVENT_KEYED_DEPTH_RE`'s shape."""
    for key, value in with_.items():
        if not isinstance(key, str):
            return False
        if isinstance(value, str):
            if "${{" in value and not (key == "fetch-depth" and EVENT_KEYED_DEPTH_RE.fullmatch(value)):
                return False
        elif not isinstance(value, (bool, int, float)):
            return False
    return True


def _tree_reference(node: object, run: str | None, loc: str) -> str | None:
    """The first word in any string of `node` (keys included) that could
    name `.github/ci/**`, or None. In the step's own `run:` the canonical
    helper call is set aside (see `check_workflow_steps`). Words are taken
    both quote-removed (`shell_lex`) and as raw text with every `\\` read as
    `/`, split at quotes and shell metacharacters, so neither spelling hides
    a reference. Shape errors are reported by the step audits, not here."""
    for label, text, _ in _string_scalars(node, loc, []):
        if label == "run:" and text is run:
            text = GITHUB_ENV_HELPER_CALL_RE.sub(" ", text)
        words = TREE_TOKEN_SPLIT_RE.split(text.replace("\\", "/"))
        for part in _shell_texts(text):
            for cmd in shell_lex.split_commands(part):
                words.extend(cmd.words)
                words.extend(cmd.writes)
        hit = next((w for w in words if w and _names_tree(w)), None)
        if hit is not None:
            return hit
    return None


CLOSED_SHAPES_NOTE = (
    "the closed pre-tool shapes (pinned checkout or setup-python with a literal with: and "
    "no env, the pinned Rust toolchain action with no with: over a closed rust-toolchain.toml, "
    "the pinned tool installer with an exact name@X.Y.Z and fallback: none, "
    "the canonical pip install with no env, a pure .github/ci tool run with "
    "allowlisted env; any timeout-minutes: a positive integer literal; no if:, and "
    "continue-on-error: true only on an advisory tool)"
)


def _step_refusal_detail(st: Step) -> list[str]:
    """Why a tree-naming step is not a `ClosedStep`, as far as a single key
    says (the shape itself is named by `CLOSED_SHAPES_NOTE`)."""
    detail = []
    if "working-directory" in st.raw:
        detail.append("under a working-directory:")
    for key in sorted(MASKING_KEYS & set(st.raw)):
        detail.append(f"with {key}: (its verdict could be masked)")
    timeout = _optional_timeout(st.raw)
    if isinstance(timeout, str):
        detail.append(f"with {timeout}")
    bad = _unadmitted_env_keys(st.raw, EnvScope.STEP)
    if bad:
        detail.append(f"with env {bad}")
    return detail


@dataclass(frozen=True)
class ToolJob:
    """A job that names `.github/ci/**`, parsed once.

    `steps` are the job's steps up to and including its last one naming the
    tree, every one a `ClosedStep`; `runner` a `RunnerLabel`; `timeout` a
    `Timeout` if any; every job key in `TOOL_JOB_KEYS` save `masking`, the
    job-level masking keys, which every `ToolStep`'s role must admit on a job
    (`ROLE_MASKING`; a job with no `ToolStep` admits none). A job carrying
    one is terminal: no job needs it, since a skipped job skips its
    dependents and each of them then reports success. A job with a VERDICT
    step carries no `needs:` at all — the same skip-then-report-success hole
    reopens transitively through any ancestor's `if:`, not only through this
    job's own masking, so a verdict job depends on nothing.
    """

    runner: RunnerLabel
    timeout: Timeout | None
    steps: tuple[ClosedStep, ...]
    masking: frozenset[str]

    @staticmethod
    def parse(
        wf: Workflow, job: WorkflowJob, steps: list[Step], jloc: str, root: str
    ) -> ToolJob | list[str] | None:
        """The job as a `ToolJob`, its refusals, or None when no step names
        the tree (the job is then not a tool job).

        In a head-free workflow (`Workspace.NONE`) no checkout exists for a
        step to rewrite, so the step half — each tree-naming step closed and
        after closed steps only — is not asked; the job half still is, with
        the job read as a verdict job (no masking key, no `needs:`), since
        nothing in it runs a `ToolStep` whose role could admit either."""
        head_free_job = wf.workspace is Workspace.NONE
        refusals: list[str] = []
        closed: list[ClosedStep] = []
        prefix: list[ClosedStep] = []
        tainted: Step | None = None
        referenced = False
        for st in steps:
            shape = parse_closed_step(st, root)
            if shape is not None and tainted is None:
                closed.append(shape)
            hit = _tree_reference(st.raw, st.run, jloc)
            if hit is not None:
                referenced = True
                if head_free_job:
                    continue
                prefix = list(closed)
                stloc = f"{jloc} step {st.label!r}"
                if tainted is not None:
                    refusals.append(
                        f"{stloc} names {hit!r} after step {tainted.label!r}, which is outside "
                        f"{CLOSED_SHAPES_NOTE} — an earlier step could have rewritten "
                        f"{PROTECTED_TREE}/ or the job's environment; refused"
                    )
                if shape is None:
                    detail = _step_refusal_detail(st)
                    note = f" ({', '.join(detail)})" if detail else ""
                    refusals.append(
                        f"{stloc} names {hit!r} but is not itself one of {CLOSED_SHAPES_NOTE}{note} "
                        f"— only those may name {PROTECTED_TREE}/; refused"
                    )
            if tainted is None and shape is None:
                tainted = st
        if not referenced:
            return None
        raw = job.raw
        runs_on = raw.get("runs-on")
        runner = RunnerLabel.parse(runs_on)
        if runner is None:
            refusals.append(
                f"{jloc} runs {PROTECTED_TREE}/ on runs-on {runs_on!r}, not one literal "
                "GitHub-hosted Ubuntu label (a fresh virtual machine per job, bash by default); refused"
            )
        for key in sorted(str(k) for k in raw):
            if key in TOOL_JOB_KEYS or key in MASKING_KEYS:
                continue
            keyed_env = ADMIN_ENVIRONMENT_JOBS.get((wf.fname, job.job_id))
            if key == "environment" and keyed_env is not None and raw[key] == keyed_env:
                # The one keyed exception: the environment's secret is the
                # tool's own token, and check 8 holds its name to this job.
                continue
            if key in ("container", "services"):
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with a job {key}: — its filesystem and "
                    "processes outlive this job's steps; refused"
                )
            else:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with a job {key}:, outside the tool job keys "
                    "(TOOL_JOB_KEYS) — it could expand, cancel, re-scope, or re-home the job "
                    "outside this check; refused"
                )
        timeout = _optional_timeout(raw)
        if isinstance(timeout, str):
            refusals.append(f"{jloc} runs {PROTECTED_TREE}/ with a job {timeout}; refused")
            timeout = None
        masking = frozenset(raw) & MASKING_KEYS
        tools = [s for s in prefix if isinstance(s, ToolStep)]
        admitted = frozenset(MASKING_KEYS)
        for t in tools:
            admitted &= ROLE_MASKING[t.role].job
        if not tools:
            admitted = frozenset()
        for key in sorted(masking):
            if key in admitted and _masking_value_admitted(key, raw[key]):
                continue
            verdicts = sorted({t.run.tool.name for t in tools if not ROLE_MASKING[t.role].job >= {key}})
            refusals.append(
                f"{jloc} runs {PROTECTED_TREE}/ with a job {key}: {raw[key]!r} — a skipped or "
                "failure-ignored job reports success to required checks (and skips the jobs "
                f"that need it), so it may mask the verdict of {verdicts or 'its steps'}; "
                "only an output tool's terminal job admits a job if:; refused"
            )
        if masking:
            dependents = sorted(j.job_id for j in wf.jobs if job.job_id in j.needs)
            if dependents:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with a job {'/'.join(sorted(masking))}: but "
                    f"job(s) {dependents} need it — a skipped job skips its dependents, which "
                    "then report success; refused"
                )
        job_needs = list(job.needs)
        if job_needs and (head_free_job or any(not ROLE_MASKING[t.role].job for t in tools)):
            refusals.append(
                f"{jloc} runs {PROTECTED_TREE}/ with needs: {job_needs!r} — a job whose tool "
                "admits no job masking (a verdict, or an advisory that steers other jobs) "
                "may depend on nothing: GitHub skips a job whose need is itself skipped, "
                "directly or through that need's own needs, the instant ANY job in the chain "
                "carries an if: (of any value), and a skipped required check reports success; "
                "refused"
            )
        for scope, container in ((EnvScope.WORKFLOW, wf.doc), (EnvScope.JOB, raw)):
            d = container.get("defaults")
            r = d.get("run") if isinstance(d, dict) else None
            if isinstance(r, dict) and "working-directory" in r:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ under a {scope.value} defaults.run.working-directory "
                    "— its relative paths would resolve outside the workspace; refused"
                )
            if isinstance(r, dict) and r.get("shell", "bash") != "bash":
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ under a {scope.value} defaults.run.shell "
                    f"{r.get('shell')!r} — a tool run is read as bash; refused"
                )
            bad = _unadmitted_env_keys(container, scope)
            if bad:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with {scope.value} env {bad}, outside the "
                    "tool env allowlist (TOOL_ENV_ALLOWLIST); refused"
                )
        if refusals or runner is None:
            return refusals
        return ToolJob(runner, timeout, tuple(prefix), masking)


def _check_tool_job(
    wf: Workflow, job: WorkflowJob, steps: list[Step], jloc: str, root: str, errors: list[str]
) -> None:
    """The ordering rule of check 7 for one job: a job naming `.github/ci/**`
    must parse as a `ToolJob` (closed steps up to its last tree reference, a
    fresh hosted Ubuntu runner, workspace-root paths, allowlisted env and job
    keys, and masking only where every tool's role admits it)."""
    parsed = ToolJob.parse(wf, job, steps, jloc, root)
    if isinstance(parsed, list):
        errors.extend(parsed)


@dataclass(frozen=True)
class LocalAction:
    """A resolved local composite action. `id` is its identity: the
    repo-root-relative path, normalized (`./x/`, `./x`, `./a/../x` are one
    path) and byte-exact — two paths case-fold-equal but not byte-equal are
    refused outright (macOS and Windows runners resolve them to one
    directory), so identity never needs folding. `display` is the path as
    written for messages, `doc` the parsed action document."""

    id: str
    display: str
    steps: list[Step]
    doc: dict


def _local_action_path(uses: str | None) -> str | None:
    """The normalized repo-root-relative path of a local `uses: ./...`
    reference, or None when `uses` is not local (a pinned third-party
    action, `docker://...`). GitHub resolves a local `uses:` against the
    repository root regardless of which file contains it."""
    if uses is None or not uses.startswith("./"):
        return None
    return posixpath.normpath(uses[2:])


class LocalActions:
    """Every local action reachable from a `uses: ./...`, resolved on disk
    the way GitHub does (repo root, then `action.yml`, then `action.yaml`).
    Resolution is the graph: nothing is discovered by glob, so no reference
    can point at an action this pass never read. Anything it cannot read as
    a composite is refused, never taken to be clean."""

    def __init__(self, root: str, policy: StepPolicy, errors: list[str]):
        self.root = root
        self.policy = policy
        self.errors = errors
        self._by_id: dict[str, LocalAction | None] = {}
        self._folded: dict[str, str] = {}
        self._closed: set[str] = set()

    def resolved(self) -> list[LocalAction]:
        """Every local action this pass resolved and loaded, by id."""
        return [a for _, a in sorted(self._by_id.items()) if a is not None]

    def lookup(self, uses: str | None) -> LocalAction | None:
        """The already-resolved action behind a local `uses:`, or None."""
        rel = _local_action_path(uses)
        return None if rel is None else self._by_id.get(rel)

    def disk_dir(self, rel: str) -> str:
        # `root` is the `.github` directory; the repository root is its parent.
        return os.path.join(os.path.dirname(self.root), rel)

    def _exact_on_disk(self, rel: str, shown: str, loc: str) -> bool:
        """Every component of `rel` present on disk is present byte-exactly,
        with no case-fold-equal sibling. A missing tail is left to `_load`."""
        parent = os.path.dirname(self.root)
        for part in rel.split("/"):
            try:
                entries = os.listdir(parent)
            except OSError:
                return True
            twins = sorted(e for e in entries if e.casefold() == part.casefold())
            if len(twins) > 1:
                self.errors.append(
                    f"{loc}: local action {shown!r} passes through {parent!r}, which holds "
                    f"case-fold-equal entries {twins} — ambiguous on a case-insensitive "
                    "runner; refused"
                )
                return False
            if twins and twins[0] != part:
                self.errors.append(
                    f"{loc}: local action {shown!r} names {part!r} but the directory holds "
                    f"{twins[0]!r} — identity is byte-exact; refused"
                )
                return False
            parent = os.path.join(parent, part)
        return True

    def audit_case_collisions(self, top: str, loc: str) -> None:
        """Refuse any directory under `top` holding two case-fold-equal
        entries, referenced or not: a case-insensitive checkout merges them."""
        for d, dirs, files in os.walk(top):
            dirs.sort()
            seen: dict[str, str] = {}
            for e in sorted(dirs + files):
                first = seen.setdefault(e.casefold(), e)
                if first != e:
                    self.errors.append(
                        f"{loc}: {d!r} holds case-fold-equal entries {first!r} and {e!r} — "
                        "a case-insensitive runner resolves both to one path; refused"
                    )

    def resolve(self, uses: str | None, loc: str) -> LocalAction | None:
        """The composite behind a local `uses:`, or None (not local, or
        refused — the refusal is recorded)."""
        rel = _local_action_path(uses)
        if rel is None:
            return None
        if rel in self._by_id:
            return self._by_id[rel]
        self._by_id[rel] = None
        other = self._folded.setdefault(rel.casefold(), rel)
        if other != rel:
            self.errors.append(
                f"{loc}: local action {uses!r} is case-fold-equal to {other!r} but not "
                "byte-equal — a case-insensitive runner resolves both to one directory; refused"
            )
            return None
        if rel in (".", "..") or rel.startswith("../") or os.path.isabs(rel):
            self.errors.append(f"{loc}: local action {uses!r} escapes the repository root; refused")
            return None
        if not self._exact_on_disk(rel, uses or rel, loc):
            return None
        action = self._load(rel, uses or rel, loc)
        self._by_id[rel] = action
        if action is not None:
            outside_steps = {k: v for k, v in action.doc.items() if k != "runs"}
            outside_steps["runs"] = {k: v for k, v in action.doc["runs"].items() if k != "steps"}
            _audit_scalars(outside_steps, f"{action.display}/action.yml:", self.policy, self.errors, step=False)
            for st in action.steps:
                sloc = f"{action.display}/action.yml: step {st.label!r}"
                _audit_step(st, sloc, self.policy, self.errors)
                hit = _tree_reference(st.raw, st.run, sloc)
                if hit is not None:
                    self.errors.append(
                        f"{sloc} names {hit!r} — a composite step runs wherever the action "
                        f"is used, outside the ordering rule for {PROTECTED_TREE}/; refused"
                    )
        return action

    def _load(self, rel: str, shown: str, loc: str) -> LocalAction | None:
        d = self.disk_dir(rel)
        found = [
            os.path.join(d, n) for n in ("action.yml", "action.yaml") if os.path.isfile(os.path.join(d, n))
        ]
        if not found:
            self.errors.append(
                f"{loc}: local action {shown!r} does not exist (no action.yml/action.yaml "
                f"at {d}) — an unresolved action cannot be audited; refused"
            )
            return None
        if len(found) > 1:
            self.errors.append(
                f"{loc}: local action {shown!r} has both action.yml and action.yaml — "
                "ambiguous; refused"
            )
            return None
        path = found[0]
        try:
            doc = _read_action(path)
        except yaml.YAMLError as e:
            self.errors.append(f"{path} is not valid YAML: {e}")
            return None
        if not isinstance(doc, dict):
            _refuse_shape(path, "the action document", "a mapping", doc, self.errors)
            return None
        runs = doc.get("runs")
        if not isinstance(runs, dict):
            _refuse_shape(path, "runs:", "a mapping", runs, self.errors)
            return None
        if runs.get("using") != "composite":
            self.errors.append(
                f"{path}: `runs.using` must be 'composite' (got {runs.get('using')!r}) — a "
                "node/docker local action is opaque to this check; refused"
            )
            return None
        display = "./" + rel
        return LocalAction(rel, display, _typed_steps(runs, path, self.errors), doc)

    def close(self, action: LocalAction, loc: str) -> None:
        """Resolve, and so audit, every local action `action` transitively
        `uses:`. A cycle or a chain past `LOCAL_ACTION_DEPTH_LIMIT` is refused."""
        self._walk(action, loc, 0, frozenset())

    def _walk(self, action: LocalAction, loc: str, depth: int, stack: frozenset[str]) -> None:
        if action.id in self._closed:
            return
        if action.id in stack:
            self.errors.append(f"{loc}: local action cycle through {action.display}; refused")
            return
        if depth >= LOCAL_ACTION_DEPTH_LIMIT:
            self.errors.append(
                f"{loc}: local action nesting exceeds {LOCAL_ACTION_DEPTH_LIMIT} levels at "
                f"{action.display} — the chain cannot be audited; refused"
            )
            return
        for st in action.steps:
            child = self.resolve(st.uses, f"{action.display}/action.yml: step {st.label!r}")
            if child is not None:
                self._walk(child, loc, depth + 1, stack | {action.id})
        self._closed.add(action.id)


def _check_mold_composite(actions: LocalActions, repo: str, errors: list[str]) -> None:
    """The mold composite installs a linker every build job trusts, so its
    shape is pinned: one `bash` step whose `run:` opens with `set -euo
    pipefail`, pins a 64-hex digest in every `digest=` arm, and runs the one
    `sha256sum --check --strict` line before any `tar`/`ln` line. A reordered
    or dropped verification is refused. Skipped when the composite is absent
    (every `uses:` of it then fails to resolve on its own)."""
    if not os.path.isfile(os.path.join(repo, MOLD_COMPOSITE_USES[2:], "action.yml")):
        return
    action = actions.resolve(MOLD_COMPOSITE_USES, "mold composite self-check")
    if action is None:
        return
    where = f"{action.display}/action.yml"
    steps = action.doc["runs"].get("steps")
    if not isinstance(steps, list) or len(steps) != 1:
        errors.append(f"{where}: the mold composite has exactly one step, got {steps!r}; refused")
        return
    (step,) = steps
    run = step.get("run") if isinstance(step, dict) else None
    if not (isinstance(step, dict) and set(step) <= {"name", "shell", "run"} and step.get("shell") == "bash"):
        errors.append(f"{where}: the mold step must be {{name?, shell: bash, run}} (got {step!r}); refused")
        return
    if not isinstance(run, str):
        errors.append(f"{where}: the mold step's run: must be a string; refused")
        return
    lines = [ln.strip() for ln in run.splitlines()]
    if not lines or lines[0] != "set -euo pipefail":
        errors.append(f"{where}: the mold run: must open with `set -euo pipefail`; refused")
    arms = [ln for ln in lines if "digest=" in ln]
    if not arms or any(not MOLD_DIGEST_ARM_RE.fullmatch(ln) for ln in arms):
        errors.append(f"{where}: every mold `digest=` line must be `<arch>) digest=<64-hex> ;;` (got {arms!r}); refused")
    verify = [i for i, ln in enumerate(lines) if MOLD_VERIFY_LINE in ln]
    install = [i for i, ln in enumerate(lines) if MOLD_INSTALL_WORD_RE.search(ln)]
    if len(verify) != 1 or not install or min(install) < verify[0]:
        errors.append(
            f"{where}: the mold run: must hold one `{MOLD_VERIFY_LINE}` line before every "
            "`tar`/`ln` line — an unverified tarball would install; refused"
        )


def _job_sub_env_scopes(job_raw: dict, loc: str, errors: list[str]) -> list[tuple[str, dict]]:
    """(scope-name, raw-container) pairs for a job's `container:` and each
    `services.<id>:` sub-scope — each may carry its own `env:` a
    rustc-wiring key could hide in, same as the job's own `env:`. A
    string `container:` (image only) has no env; any other non-mapping
    shape is refused."""
    scopes: list[tuple[str, dict]] = []
    if "container" in job_raw:
        container = job_raw["container"]
        if isinstance(container, dict):
            scopes.append(("container", container))
            _refuse_unpinned_image(container.get("image"), f"{loc} container", errors)
        elif isinstance(container, str):
            _refuse_unpinned_image(container, f"{loc} container", errors)
        else:
            _refuse_shape(loc, "container:", "a mapping or image string", container, errors)
    if "services" in job_raw:
        services = job_raw["services"]
        if not isinstance(services, dict):
            _refuse_shape(loc, "services:", "a mapping", services, errors)
        else:
            for sid, svc in services.items():
                if isinstance(svc, dict):
                    scopes.append((f"service {sid!r}", svc))
                    _refuse_unpinned_image(svc.get("image"), f"{loc} service {sid!r}", errors)
                else:
                    _refuse_shape(loc, f"service {sid!r}", "a mapping", svc, errors)
    return scopes


def check_workflow_steps(wfs: WorkflowSet, errors: list[str]) -> LocalActions:
    """Checks 6 and 7 over every step of every workflow and reachable local action.
    Returns the resolved local actions, the traversal check 24 reads.

    No job wraps or replaces rustc, and only `main` saves a
    cache. Refused:
      (a) a step (in a workflow or reachable local action) running a
          `CACHE_WRITERS` action (case-folded, any ref) that its row does not
          hold to saving only on `main`, or a subpath of a listed repo that
          no row models;
      (b) an `env:` key naming a wrapper var or a rustc-replacing var
          (`RUSTC`, `CARGO_BUILD_RUSTC`) (case-folded) at workflow, job,
          container, service, or step scope, in a workflow or any reachable
          local action; an `env:` that is present but not a plain mapping is
          refused outright;
      (c) free text naming a wrapper var, a rustc-replacing var, or cargo's
          `rustc-wrapper` spelling in any string key or value of a workflow,
          job, step, or local action's metadata (`run:`, `shell:`, `env:`,
          `with:`, `name:`, `if:`, `strategy.matrix`, `on.*.inputs`,
          `defaults.run.shell`, any nesting up to STRING_SCALAR_DEPTH_LIMIT)
          — any syntax, `$GITHUB_ENV` or not (YAML comments are not values
          and are never read);
      (e) a third-party `uses:` not pinned to a 40-hex commit SHA, a
          `docker://` `uses:` or a job `container:`/`services:` image not
          pinned to a sha256 digest;
      (f) any text (every place (c) reads) naming, in any case or syntax,
          GITHUB_ENV/PATH/STATE/OUTPUT/STEP_SUMMARY (an append to
          GITHUB_OUTPUT/GITHUB_STEP_SUMMARY by exact name excepted), the
          runner's command files, `ACTIONS_ALLOW_UNSECURE_COMMANDS`, or a
          legacy `::` command; a `github`/`env` expression access other
          than a literal `.name`, or `github.<command-file property>`; a
          `GITHUB_WORKSPACE` other than a plain read; and any reference to
          `ci/github-env.sh` other than its canonical call in a step's
          `run:` with a bare key listed in `ci/github-env-allowlist.txt`
          (itself validated: `CI_JOB_[A-Z0-9_]+`, and no wiring, runner,
          toolchain, loader, or interpreter key);
      (g) a `pip install` other than `--require-hashes --only-binary :all:
          -r $GITHUB_WORKSPACE/.github/ci/requirements.txt` with that one
          file exactly once, and any `pipx`/`easy_install`, judged on
          quote-removed words (`p""ip` is `pip`);
      (h) a `shell:` or `defaults.run.shell` other than bash, pwsh, or
          powershell, bare (any other value is a command template);
      (i) the ordering rule (`_check_tool_job`): a step naming
          `.github/ci/**` that is not itself a `ClosedStep`
          (`parse_closed_step`), or that runs after any step outside them —
          any other step may rewrite the tree or the job's environment
          first, so the tools' trust is monotone taint, not a list of write
          spellings. Every shape is an allowlist: a tool step is one
          `ToolRun` (`python3`/`bash`/direct, one `TreeFile` present on
          disk, bare flags; no `${{ }}`, operator, redirection, or second
          line); an action or pip step carries no `env:`; every workflow,
          job, and tool-step `env:` key is a `ToolEnvKey` of
          `TOOL_ENV_ALLOWLIST` for its scope. A job that runs the tree must
          parse as a `ToolJob`: a runs-on other than one literal
          GitHub-hosted Ubuntu label (`RunnerLabel`), a job key outside
          `TOOL_JOB_KEYS`, a `timeout-minutes` that is not a positive integer
          literal (`Timeout`), a masking key its tools' roles do not admit,
          a job `if:` on a job another job needs, a `needs:` on a job with a
          VERDICT or ADVISORY step (a skipped ancestor, anywhere up the `needs:` chain,
          skips it too, and a skipped required check reports success), a
          `working-directory` at step or defaults scope, or a
          `defaults.run.shell` other than bash is refused. In every job, a
          `working-directory` (step, composite
          step, or defaults) assembled at run time or with a `.github`
          component, as written (`\\` read as `/`) or resolved on disk, is
          refused: a relative `ci/...` under it names the tree unspelled.
          The raw-text scan reads `\\` as `/`. The canonical
          `ci/github-env.sh` call is not a reference: a step after a
          non-closed step already runs arbitrary code with the env file
          open, so the helper grants it nothing, and the helper is not a
          verdict. A composite step naming the tree is refused (it runs
          wherever the action is used). Beneath (i), a quote-removed scan
          (brace expansion, wrapper flags, `xargs`, `sh -c` text, and a
          shell fed unseen standard input all resolved) refuses a write into
          the tree as defence in depth. Both guard a checked-out tree: in a
          head-free workflow (`Workspace.NONE`, from `head_free`) no step
          or job `uses:` anything and nothing runs `git`, so no checkout
          exists; there only the job half of (i) is asked, the job read as
          a verdict job (`ToolJob.parse`), and the write scan is not run;
      (j) any `${{ }}` in a shell-text position (`ShellTextPosition`): a
          step's `run:` (workflow or local composite), the `with.script`
          of an `actions/github-script` step (case-folded, any ref), and
          every action input named in `ACTION_SHELL_INPUTS` (a VM action's
          `with.run`/`with.prepare`, any action's `with.command`). The
          runner expands an expression before the interpreter parses the
          text, so its value, whatever context it reads, would become
          syntax; every value enters through `env:` and is read as
          `"$NAME"` (bash), `$env:NAME` (pwsh), or `process.env.NAME`.
          A quote-removed word in `EVAL_WORDS` (`eval`, pwsh
          `Invoke-Expression`/`iex`) in a `run:` or an action shell input
          (here-document bodies included) is refused too: it re-parses an
          `env:` value as shell.
    Every local `uses: ./...` is resolved on disk from the repo root
    (`action.yml`, then `action.yaml`); an unresolvable, ambiguous, non-
    composite (node/docker), cyclic, or over-deep (> LOCAL_ACTION_DEPTH_LIMIT)
    reference is refused. Identity is the normalized, byte-exact path: a
    reference, or any entry under `.github/actions/` referenced or not, that
    is case-fold-equal to another path but not byte-equal is refused. A
    job-level `uses:` (reusable workflow, local or remote) is refused. A
    malformed shape (`jobs:`, `steps:`, a job, a step, `env:`, `defaults:`,
    `container:`, `services:`) is refused, never skipped.

    LIMIT — static YAML cannot see, and this check does NOT prove absent:
      - a third-party action that itself exports a wrapper into the job, or
        one that `CACHE_FREE` classifies as saving no cache yet saves one;
      - a repo script or interpreter snippet invoked from `run:` (`run:
        tools/ci/wire.sh`, `python -c ...`) that writes a wrapper or the env
        file under a name it assembles at run time, or a package manager
        (npm, cargo, apt, docker) fetching by a movable name;
      - an `env:`/`with:` value whose key name arrives only through `${{ }}`
        (`vars`, `secrets`, outputs);
      - a rustc replacement outside the named keys (a `PATH` entry shadowing
        `rustc`, a `rustup` toolchain override, a linker/runner setting);
      - run-time string assembly inside `run:` that builds a command-file
        name or a command the text scan never sees whole: a
        variable name concatenated from parts, `${!x}` indirection, a glob
        over the runner temp directory, a decoded payload piped to a shell;
      - what a step writes into GITHUB_OUTPUT (content, a multiline
        delimiter) and how a later `${{ steps.*.outputs.* }}` in a
        non-shell position (`with:`, `if:`) uses it;
      - under (j), an `env:` value a script hands to a program that parses
        its argument as code (`bash -c "$X"`, `sh -c`, `python -c`, a
        template engine): legitimate tools take author-written `-c` text,
        so the verifier cannot tell the two apart; and interpreter
        variables (`PYTHON*`) that steer the canonical pip install;
      - a `run:` that reads a runner variable (`$GITHUB_EVENT_NAME`,
        `$GITHUB_REF`, ..) in the shell rather than through `${{ }}`: the
        text scan here does not model it (check 23 refuses the literal names
        in its region only);
      - shadowing a checked command by means other than a shell function or
        alias written in the same `run:` (a `PATH` entry, `BASH_ENV`, a
        sourced file);
      - under (i), a runner that carries a GitHub-hosted label but is not
        one: the label test assumes the repository registers no self-hosted
        runner (it registers none; one labelled `ubuntu-latest` would keep
        its disk across jobs); a step that runs the tree spelled so no word
        names it (`${d}hub/ci`, a relative path after `cd .github`, a
        pure-wildcard `.*/ci`) is not seen as a tool step, so its verdict is
        not one this rule vouches for; and, for the same reason, a symlink
        to the tree created at run time by an unrecognised step earlier in
        the same job (a hosted runner is a fresh machine per job, so no
        other job's link survives into it) and then run through a path no
        word spells as the tree;
      - in the defence-in-depth write scan beneath (i) (these are closed
        only because (i) refuses the tool after any such step): a path the
        words do not spell (`d=.git; ${d}hub/ci`, a relative path after
        `cd`), an interpreter snippet, an archive extractor, `find -exec`,
        a whole-tree `git checkout`/`git reset`, an action's `with:`, and
        pwsh text (lexed as POSIX);
      - an attacker-controlled `${{ github.event.* }}` value interpolated
        straight into `run:` text (passing it through `env:` is the safe form);
      - a legacy `::set-env` command assembled by the shell at run time (the
        quote-concatenated `::set-""env` spelling is refused);
      - installers that fetch without pip's hash checking beyond the refused
        `setup.py install`, `uv pip`, `uv tool`, `uvx`, `pipx`, and
        `easy_install`;
      - `run: true` (or any non-`run:` step form) is not a `ToolRun` and so
        is not a tool step at all — it neither names the tree nor is
        refused for failing to (a required job is held to a decider by
        check 1c, not here);
      - which tool a required context is meant to report is trusted: check
        1c proves that some admitted decider ran, not that it is the right
        one.
    Those are review-gated, not machine-gated.
    """
    root = wfs.root
    start = len(errors)
    policy = StepPolicy(
        load_github_env_allowlist(errors, root), os.path.dirname(os.path.abspath(root)), Workspace.CHECKOUT
    )
    actions = LocalActions(root, policy, errors)
    _check_mold_composite(actions, os.path.dirname(os.path.abspath(root)), errors)

    # Defence in depth: every action on disk under `.github/actions/` is
    # audited even when nothing references it yet. Reachability never relies
    # on this list — it comes from resolving each `uses:`.
    actions.audit_case_collisions(os.path.join(root, "actions"), "local action audit")
    for pattern in ("action.yml", "action.yaml"):
        for path in sorted(glob.glob(os.path.join(root, "actions", "**", pattern), recursive=True)):
            rel = os.path.relpath(os.path.dirname(path), root).replace(os.sep, "/")
            actions.resolve(f"./.github/{rel}", "local action audit")

    base_policy = policy
    for wf in wfs.workflows:
        policy = replace(base_policy, workspace=wf.workspace)
        triggers = _triggers(wf.doc)
        foreign = "an unrecognised `on:`" if triggers is None else ", ".join(sorted(triggers - CACHE_SAVE_TRIGGERS))
        wloc = f"{wf.fname}: workflow-level"
        _refuse_env_keys(_scoped_env(wf.doc, f"{wloc} env", errors), wloc, errors)
        _audit_defaults(wf.doc, wf.fname, policy.repo_top, errors)
        _audit_scalars({k: v for k, v in wf.doc.items() if k != "jobs"}, wloc, policy, errors, step=False)
        for job in wf.jobs:
            jloc = f"{wf.fname}: job {job.job_id!r}"
            _refuse_env_keys(_scoped_env(job.raw, f"{jloc} env", errors), jloc, errors)
            _audit_defaults(job.raw, jloc, policy.repo_top, errors)
            _audit_scalars({k: v for k, v in job.raw.items() if k != "steps"}, jloc, policy, errors, step=False)
            for scope_name, scope_raw in _job_sub_env_scopes(job.raw, jloc, errors):
                sloc = f"{jloc} {scope_name}"
                _refuse_env_keys(_scoped_env(scope_raw, f"{sloc} env", errors), sloc, errors)
            if "uses" in job.raw:
                errors.append(
                    f"{jloc}: calls a reusable workflow ({job.raw['uses']!r}) — its jobs "
                    "are outside this check; refused"
                )
            steps = _typed_steps(job.raw, jloc, errors)
            for st in steps:
                stloc = f"{jloc} step {st.label!r}"
                _audit_step(st, stloc, policy, errors)
                action = actions.resolve(st.uses, stloc)
                if action is not None:
                    actions.close(action, stloc)
                if not _reaches_cache_save(st, actions):
                    continue
                if foreign:
                    errors.append(
                        f"{stloc} saves a cache on `main`, but the workflow also runs on {foreign}, where "
                        "`github.ref` is the default branch while the run handles content no push to it made, "
                        "so the save writes the cache `main` and release runs restore; refused"
                    )
                off_path = _off_cache_path(wf, job, triggers)
                if off_path is not None:
                    errors.append(
                        f"{stloc} saves a cache off the pull-request and merge-queue path: {off_path}; "
                        "its entry evicts the caches those runs read on every run (one LRU store under "
                        "the 10 GB cap); refused"
                    )
            _check_tool_job(wf, job, steps, jloc, root, errors)

    # One defect reached from several sites is reported once.
    own = list(dict.fromkeys(errors[start:]))
    del errors[start:]
    errors.extend(own)
    return actions



# Check 24: what each `action_metadata` refusal kind is as a typed refusal.
_METADATA_REFUSAL_KIND: dict[action_metadata.RefusalKind, ErrorKind] = {
    action_metadata.RefusalKind.MALFORMED: ErrorKind.ACTION_METADATA_MALFORMED,
    action_metadata.RefusalKind.UNPROVEN: ErrorKind.ACTION_METADATA_UNPROVEN,
}
ACTION_METADATA_DIR = action_metadata.RECORDS_DIR
# A `docker://` step runs an image, not an action: no metadata declares an
# input, and the runner reads only `args` and `entrypoint`.
_DOCKER_STEP_INPUTS = action_metadata.ActionInputs(frozenset(), frozenset(), frozenset(), docker=True)


def _action_steps(wfs: WorkflowSet, actions: LocalActions) -> list[tuple[str, str, Step]]:
    """(file, location, step) for every workflow step and every step of a
    local action check 6 resolved: the one traversal checks 6 and 24 share.
    Shape refusals are check 6's and are not repeated here."""
    out: list[tuple[str, str, Step]] = []
    for wf in wfs.workflows:
        for job in wf.jobs:
            for st in _typed_steps(job.raw, "", []):
                out.append((wf.fname, f"job {job.job_id!r} step {st.label!r}", st))
    for action in actions.resolved():
        for st in action.steps:
            out.append((f"{action.display}/action.yml", f"step {st.label!r}", st))
    return out


def remote_pins(root: str = REPO_ROOT) -> set[action_metadata.RemotePin]:
    """Every pinned remote action a workflow or reachable local action
    `uses:`, read through check 6's traversal (`action_metadata.py --write`
    enumerates the records to fetch from it)."""
    scratch: list[str] = []
    wfs = WorkflowSet.load(root)
    actions = check_workflow_steps(wfs, scratch)
    pins: set[action_metadata.RemotePin] = set()
    for _, _, st in _action_steps(wfs, actions):
        if st.uses is not None and PINNED_REMOTE_USES_RE.match(st.uses):
            pin = action_metadata.RemotePin.parse(st.uses)
            if isinstance(pin, action_metadata.RemotePin):
                pins.add(pin)
    return pins


def _check_with_keys(
    fname: str, loc: str, uses: str, with_: dict, inputs: action_metadata.ActionInputs, refuse
) -> None:
    """One step's `with:` against its action's proven inputs: every key a
    string spelled byte-exactly as a declared input (or `args`/`entrypoint`
    on a docker action), no two keys folding equal, every required input
    with no default present, and no deprecated input passed."""
    admitted = inputs.declared | (action_metadata.DOCKER_IMPLICIT_INPUTS if inputs.docker else frozenset())
    by_fold: dict[str, str] = {}
    keys: set[str] = set()
    for k in with_:
        if not isinstance(k, str):
            refuse(ErrorKind.ACTION_INPUT_UNDECLARED, fname, f"{loc} with:", f"key {k!r} is not a string and names no input; refused")
            continue
        keys.add(k)
        twin = by_fold.setdefault(action_metadata.fold_input_name(k), k)
        if twin != k:
            refuse(
                ErrorKind.ACTION_INPUT_CASE_VARIANT, fname, f"{loc} with:",
                f"keys {twin!r} and {k!r} fold equal; GitHub reads them as one input; refused",
            )
        if k in admitted:
            continue
        spelled = sorted(d for d in admitted if action_metadata.fold_input_name(d) == action_metadata.fold_input_name(k))
        if spelled:
            refuse(
                ErrorKind.ACTION_INPUT_CASE_VARIANT, fname, f"{loc} with.{k}",
                f"is a case variant of the declared input {spelled[0]!r}; spell it byte-exactly; refused",
            )
        else:
            refuse(
                ErrorKind.ACTION_INPUT_UNDECLARED, fname, f"{loc} with.{k}",
                f"is not an input {uses!r} declares (declared: {sorted(admitted)}); GitHub only warns and the "
                "setting does nothing; refused",
            )
    for name in sorted(inputs.required_no_default - keys):
        refuse(
            ErrorKind.ACTION_INPUT_REQUIRED_MISSING, fname, f"{loc} with:",
            f"omits {name!r}, an input {uses!r} requires with no default (GitHub does not enforce it); refused",
        )
    for name in sorted(inputs.deprecated.intersection(keys)):
        refuse(
            ErrorKind.ACTION_INPUT_DEPRECATED, fname, f"{loc} with.{name}",
            f"is deprecated by {uses!r} (its metadata carries a `deprecationMessage`); refused",
        )


def check_action_inputs(
    wfs: WorkflowSet,
    actions: LocalActions,
    errors: list[str],
    records_dir: str = ACTION_METADATA_DIR,
    script_actions: dict[str, ScriptAction] | None = None,
) -> None:
    """Check 24 (see the module docstring)."""
    rows = SCRIPT_ACTIONS if script_actions is None else script_actions
    shown_dir = os.path.relpath(records_dir, os.path.dirname(os.path.dirname(os.path.dirname(records_dir))))

    def refuse(kind: ErrorKind, fname: str, path: str, detail: str) -> None:
        errors.append(ManifestError(kind, fname, path, detail).render())

    steps = _action_steps(wfs, actions)
    step_uses = {st.uses for _, _, st in steps if st.uses}
    pins: dict[str, action_metadata.RemotePin] = {}
    paths_by_key: dict[action_metadata.RecordKey, set[tuple[str, ...]]] = {}
    for uses in sorted(step_uses | set(rows)):
        if not PINNED_REMOTE_USES_RE.match(uses):
            continue  # not content-pinned: refused by check 7 (a row, by check 1c)
        pin = action_metadata.RemotePin.parse(uses)
        if isinstance(pin, action_metadata.Refusal):
            refuse(ErrorKind.ACTION_METADATA_MALFORMED, "workflows", f"uses: {uses}", f"{pin.detail}; refused")
            continue
        pins[uses] = pin
        if uses in step_uses:
            paths_by_key.setdefault(pin.key, set()).add(pin.path)

    on_disk, misnamed = action_metadata.scan_records(records_dir)
    for r in misnamed:
        refuse(ErrorKind.ACTION_METADATA_MALFORMED, shown_dir, "", f"{r.detail}; refused")
    proven: dict[action_metadata.RecordKey, dict[tuple[str, ...], action_metadata.ActionInputs]] = {}
    for key, paths in sorted(paths_by_key.items()):
        where = "/".join(key)
        path = on_disk.get(key)
        if path is None:
            refuse(
                ErrorKind.ACTION_METADATA_MISSING, shown_dir, where,
                f"no record proves the inputs of this pin; run `{action_metadata.WRITE_COMMAND}` and commit the "
                "record; refused",
            )
            continue
        record = action_metadata.ActionRecord.load(path)
        got = record if isinstance(record, action_metadata.Refusal) else action_metadata.prove(key[2], paths, record)
        if isinstance(got, action_metadata.Refusal):
            refuse(
                _METADATA_REFUSAL_KIND[got.kind], shown_dir, where,
                f"{got.detail}; regenerate with `{action_metadata.WRITE_COMMAND}`, never by hand; refused",
            )
            continue
        proven[key] = got
    for key in sorted(set(on_disk) - set(paths_by_key)):
        refuse(
            ErrorKind.ACTION_METADATA_STALE, shown_dir, "/".join(key),
            f"no step uses this pin; remove the record (`{action_metadata.WRITE_COMMAND}` deletes it)",
        )

    for uses, row in sorted(rows.items()):
        pin = pins.get(uses)
        declared = None if pin is None else proven.get(pin.key, {}).get(pin.path)
        if declared is None:
            refuse(
                ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS",
                f"{uses!r} has no proven input set to admit inputs from; refused",
            )
        elif not row.inputs <= declared.declared:
            refuse(
                ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS",
                f"{uses!r} admits {sorted(row.inputs - declared.declared)}, which the pinned action does not "
                f"declare (it declares {sorted(declared.declared)}); refused",
            )

    for fname, loc, st in steps:
        with_ = st.raw.get("with", {})
        if not isinstance(with_, dict):
            continue  # refused by check 6
        uses = st.uses
        if uses is None:
            if "with" in st.raw:
                refuse(ErrorKind.ACTION_INPUT_UNDECLARED, fname, loc, "passes `with:` but runs no action; refused")
            continue
        inputs: action_metadata.ActionInputs | None
        if uses.startswith("docker://"):
            inputs = _DOCKER_STEP_INPUTS
        elif uses.startswith("./"):
            local = actions.lookup(uses)
            if local is None:
                continue  # unresolved: refused by check 6
            parsed = action_metadata.ActionInputs.from_doc(local.doc)
            if isinstance(parsed, action_metadata.Refusal):
                refuse(ErrorKind.ACTION_METADATA_MALFORMED, f"{local.display}/action.yml", "inputs:", f"{parsed.detail}; refused")
                continue
            inputs = parsed
        else:
            pin = pins.get(uses)
            inputs = None if pin is None else proven.get(pin.key, {}).get(pin.path)
            if inputs is None:
                continue  # unpinned (check 7) or its record refused above
            _check_cache_writer(fname, loc, uses, inputs, refuse)
        _check_with_keys(fname, loc, uses, with_, inputs, refuse)


def _check_cache_writer(fname: str, loc: str, uses: str, inputs: action_metadata.ActionInputs, refuse) -> None:
    """A pinned remote action against `CACHE_WRITERS`: one declaring an
    input whose folded name contains `cache` must have a row (check 6 holds
    the step to it), any other one a `CACHE_FREE` row, and a row must name
    only inputs the action declares, or the rule it states pins nothing."""
    row = cache_keys.cache_writer(uses)
    if isinstance(row, str):
        return  # refused by check 6
    if row is None:
        cachey = sorted(d for d in inputs.declared if "cache" in action_metadata.fold_input_name(d))
        if cachey:
            refuse(
                ErrorKind.CACHE_WRITER_UNMODELLED, fname, loc,
                f"runs {uses!r}, which declares the cache inputs {cachey} but has no `CACHE_WRITERS` row holding "
                "it to saving only on main; refused",
            )
        elif cache_keys.remote_key(uses) not in cache_keys.CACHE_FREE:
            refuse(
                ErrorKind.CACHE_WRITER_UNMODELLED, fname, loc,
                f"runs {uses!r}, which neither a `CACHE_WRITERS` row holds to saving only on main nor "
                "`CACHE_FREE` classifies as saving no cache; refused",
            )
        return
    missing = sorted(k for k, _ in row.inputs if k not in inputs.declared)
    if missing:
        refuse(
            ErrorKind.CACHE_WRITER_ROW_INVALID, "cache_keys.py", "CACHE_WRITERS",
            f"the {row.name!r} row pins {missing}, which {uses!r} does not declare (it declares "
            f"{sorted(inputs.declared)}); refused",
        )


def check_ci_suites_required(wfs: WorkflowSet, entries: list[dict], errors: list[str]) -> None:
    """Check 21 (see the module docstring)."""
    root = wfs.root
    gate_producer = {
        str(e["context"]): str(e["producer"])
        for e in entries
        if isinstance(e, dict) and e.get("disposition") == "gate" and e.get("context") and e.get("producer")
    }
    suites = sorted(os.path.basename(p) for p in glob.glob(os.path.join(root, "ci", "test_*.py")))
    run_by: dict[str, list[str]] = {s: [] for s in suites}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            job = wj.raw
            context = str(job.get("name", wj.job_id))
            if gate_producer.get(context) != wf.fname:
                continue
            if "if" in job or "continue-on-error" in job:
                continue
            for step in job.get("steps") if isinstance(job.get("steps"), list) else []:
                if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                    continue
                if any(k in step for k in ("if", "continue-on-error", "working-directory")):
                    continue
                run = shell_lex.trim(step["run"])
                for suite, sites in run_by.items():
                    if run in (f"python3 .github/ci/{suite}", f"python3 .github/ci/{suite} -v"):
                        sites.append(f"{wf.fname}: job {wj.job_id!r}")
    for suite, sites in run_by.items():
        if not sites:
            errors.append(
                f"check 21: .github/ci/{suite} is run by no required job — add a step whose whole `run:` is "
                f"`python3 .github/ci/{suite} -v` to an unconditional `gate` job (ci.yml `artifact-guard`)"
            )


# Check 22: the workspace members whose feature matrix another check owns, each
# with its reason. Every other member's `[features]` keys must be compiled by a
# required ci.yml job.
FEATURE_COVERAGE_EXEMPT = {
    "src/runtime/rust": "its feature matrix is owned by the `runtime-feature-combos` job",
}
# Cargo's feature flags: a command naming one whose text cannot be read is refused.
_FEATURE_FLAG_TEXT = re.compile(r"--features|--all-features|--no-default-features|(?<![\w-])-F\b")
# Subcommands that compile a selected package's test targets.
_TEST_COMPILING = frozenset({"test", "bench", "nextest run", "nextest archive", "nextest list"})


@dataclass(frozen=True)
class _DepEdge:
    """A dependency of one workspace member on another."""

    target: str
    features: tuple[str, ...]
    default: bool
    optional: bool
    dev: bool


@dataclass
class _FeatureMember:
    name: str
    features: dict[str, list[str]]
    edges: list[_DepEdge]


def _str_list(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _feature_members(repo: str, errors: list[str]) -> dict[str, _FeatureMember] | None:
    """Each workspace member's package name, `[features]` table and
    dependency edges onto other members, keyed by directory; None (with the
    reason in `errors`) when the workspace cannot be read."""
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(top, str):
        errors.append(f"check 22: the root Cargo.toml {top}; refused")
        return None
    ws = top.get("workspace")
    dirs = ws.get("members") if isinstance(ws, dict) else None
    if not isinstance(dirs, list) or not all(isinstance(d, str) for d in dirs):
        errors.append("check 22: the root Cargo.toml needs a literal `[workspace] members` list; refused")
        return None
    ws_deps = ws.get("dependencies") if isinstance(ws, dict) else None
    ws_deps = ws_deps if isinstance(ws_deps, dict) else {}
    docs: dict[str, dict[str, object]] = {}
    for d in dirs:
        doc = _load_toml(os.path.join(repo, d, "Cargo.toml"))
        if isinstance(doc, str):
            errors.append(f"check 22: {d}/Cargo.toml {doc}; refused")
            return None
        docs[d] = doc
    names: dict[str, str] = {}
    dir_name: dict[str, str] = {}
    for d, doc in docs.items():
        pkg = doc.get("package")
        name = pkg.get("name") if isinstance(pkg, dict) else None
        if not isinstance(name, str):
            errors.append(f"check 22: {d}/Cargo.toml names no package; refused")
            return None
        names[name] = d
        dir_name[d] = name
    members: dict[str, _FeatureMember] = {}
    for d, doc in docs.items():
        raw = doc.get("features")
        table = {k: _str_list(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
        targets = doc.get("target")
        scopes = [doc] + [t for t in (targets.values() if isinstance(targets, dict) else []) if isinstance(t, dict)]
        edges: list[_DepEdge] = []
        for scope in scopes:
            for kind, dev in (("dependencies", False), ("build-dependencies", False), ("dev-dependencies", True)):
                deps = scope.get(kind)
                for key, spec in deps.items() if isinstance(deps, dict) else []:
                    if not isinstance(spec, dict):
                        continue
                    base = ws_deps.get(key) if spec.get("workspace") is True else None
                    base = base if isinstance(base, dict) else {}
                    package = spec.get("package", base.get("package", key))
                    target = names.get(package) if isinstance(package, str) else None
                    if target is None:
                        continue
                    edges.append(
                        _DepEdge(
                            target,
                            tuple(_str_list(base.get("features")) + _str_list(spec.get("features"))),
                            spec.get("default-features", base.get("default-features", True)) is not False,
                            spec.get("optional") is True,
                            dev,
                        )
                    )
        members[d] = _FeatureMember(dir_name[d], table, edges)
    return members


def _feature_closure(
    members: dict[str, _FeatureMember], roots: set[str], seeds: set[tuple[str, str]], tests: bool
) -> set[tuple[str, str]]:
    """Every `(member directory, feature)` active when `roots` compile with
    `seeds` switched on: the seeds, the `features = [..]` that the
    (non-optional) edges of each compiled member name, all closed over the
    members' feature tables. A root's dev-dependency edges count when `tests`
    compiles its test targets; an optional edge, and a weak `x?/f` entry, is
    never counted."""
    by_name = {m.name: d for d, m in members.items()}
    compiled: set[str] = set(roots)
    active: set[tuple[str, str]] = set()
    wanted: set[tuple[str, str]] = set(seeds)
    changed = True
    while changed:
        before = (len(compiled), len(active), len(wanted))
        for d in sorted(compiled):
            for edge in members[d].edges:
                if edge.optional or (edge.dev and not (tests and d in roots)):
                    continue
                compiled.add(edge.target)
                wanted.update((edge.target, f) for f in edge.features)
                if edge.default:
                    wanted.add((edge.target, "default"))
        for d, f in sorted(wanted):
            if d not in compiled or (d, f) in active or f not in members[d].features:
                continue
            active.add((d, f))
            for entry in members[d].features[f]:
                # `dep:x` names no feature; `x?/f` switches `f` on only when
                # the optional dependency `x` is already on, which an optional
                # edge never is here.
                if entry.startswith("dep:") or "?/" in entry:
                    continue
                if "/" in entry:
                    pkg, feat = entry.split("/", 1)
                    target = by_name.get(pkg)
                    if target is not None:
                        wanted.add((target, feat))
                else:
                    wanted.add((d, entry))
        changed = before != (len(compiled), len(active), len(wanted))
    return active


def _required_ci_jobs(entries: list[dict], wf: Workflow) -> list[dict]:
    """The jobs of `wf` whose outcome a required context reports: a `gate`
    entry produced by it names the job, or aggregates it."""
    gates = [e for e in entries if isinstance(e, dict) and e.get("disposition") == "gate" and e.get("producer") == wf.fname]
    out: list[dict] = []
    for wj in wf.jobs:
        ctx = str(wj.raw.get("name", wj.job_id))
        reported = any(
            str(e.get("context")) == ctx
            or wj.job_id in (e.get("aggregates") or [])
            for e in gates
        )
        if reported:
            out.append(wj.raw)
    return out


def _always_runs(node: object) -> bool:
    """Whether a job or step is neither dead nor masked: no literal-false
    `if:` and no `continue-on-error` that could mask it."""
    if not isinstance(node, dict):
        return False
    if "continue-on-error" in node and node["continue-on-error"] is not False:
        return False
    return str(node.get("if", "true")).strip().lower() not in ("false", "${{ false }}")


def _unconditional_step(step: object) -> bool:
    """Whether a step runs whenever its job does: no `if:` at all and no
    masking `continue-on-error`. Check 11 governs job conditions only; a step
    `if:` can skip the step while the job, and the phase verdict reading it,
    succeeds — so a step with any `if:` proves nothing ran."""
    return _always_runs(step) and isinstance(step, dict) and "if" not in step


def _invocation_roots(
    inv: cargo_invocation.CargoInvocation, sel: cargo_invocation.Selection, members: dict[str, _FeatureMember]
) -> set[str]:
    """The member directories `inv` compiles at the top; empty for a
    `--workspace` run that excludes members (what stays is not read)."""
    if sel.whole_workspace:
        return set() if "--exclude" in inv.command else set(members)
    by_name = {m.name: d for d, m in members.items()}
    roots = set(sel.dirs)
    for spec in sel.packages:
        d = by_name.get(spec.rsplit("#", 1)[-1].split("@", 1)[0])
        if d is not None:
            roots.add(d)
    return roots.intersection(members)


def _invocation_seeds(
    inv: cargo_invocation.CargoInvocation, roots: set[str], members: dict[str, _FeatureMember]
) -> set[tuple[str, str]]:
    """The `(member directory, feature)` pairs `inv`'s feature flags switch on."""
    by_name = {m.name: d for d, m in members.items()}
    seeds: set[tuple[str, str]] = set()
    for d in roots:
        if inv.all_features:
            seeds.update((d, f) for f in members[d].features)
        elif not inv.no_default_features:
            seeds.add((d, "default"))
        for flag in inv.features:
            pkg, _, feat = flag.rpartition("/")
            if not pkg:
                seeds.add((d, feat))
                continue
            target = by_name.get(pkg.rstrip("?"))
            if target is not None:
                seeds.add((target, feat))
    return seeds


def check_feature_coverage(
    wfs: WorkflowSet, entries: list[dict], errors: list[str], tracked: list[str] | None = None
) -> None:
    """Check 22 (see the module docstring)."""
    root = wfs.root
    repo = os.path.dirname(root)
    members = _feature_members(repo, errors)
    layout = _workspace_layout(repo, tracked)
    if isinstance(layout, str):
        errors.append(f"check 22: {layout}; cannot tell what a cargo command compiles")
        return
    if members is None:
        return
    covered: set[tuple[str, str]] = set()
    for wf in wfs.workflows:
        if wf.fname != "ci.yml":
            continue
        for job in _required_ci_jobs(entries, wf):
            if not _always_runs(job):
                continue
            for found in _job_cargo(job, repo, wf.doc, unconditional=True):
                inv = found.invocation
                if isinstance(inv, str):
                    if _FEATURE_FLAG_TEXT.search(found.line):
                        errors.append(f"check 22: `{found.line}` names features but cannot be read ({inv}); refused")
                    continue
                if inv.subcommand not in cargo_invocation.COMPILING or inv.subcommand == "install":
                    continue
                sel = cargo_invocation.select(inv, found.cwd, layout)
                if isinstance(sel, str) or not sel.in_workspace:
                    continue
                roots = _invocation_roots(inv, sel, members)
                tests = inv.subcommand in _TEST_COMPILING or (
                    isinstance(inv.selection, cargo_invocation.ExplicitTargets)
                    and (inv.selection.all_tests or bool(inv.selection.tests))
                )
                covered.update(_feature_closure(members, roots, _invocation_seeds(inv, roots, members), tests))
    for d, m in sorted(members.items()):
        if d in FEATURE_COVERAGE_EXEMPT:
            continue
        for feature in sorted(m.features):
            if (d, feature) not in covered:
                errors.append(
                    f"check 22: feature {feature!r} of workspace member {d} ({m.name}) is enabled by no "
                    "command of a required ci.yml job — add it to a `--features` list of a required job's "
                    "cargo command (or a `features = [..]` dependency edge from a compiled member)"
                )
    for d in sorted(FEATURE_COVERAGE_EXEMPT):
        if d not in members or not members[d].features:
            errors.append(
                f"check 22: FEATURE_COVERAGE_EXEMPT names {d!r}, which is not a workspace member "
                "with features; drop it"
            )


# Check 25: every wasm32 (target, feature set) the runtime builds or tests is
# linted with `-D warnings` in the one required job that owns the wasm floor.
WASM_LINT_JOB = "wasm-floor"
_WASM_CLIPPY_TAIL = ["-D", "warnings"]


@dataclass(frozen=True)
class _WasmLeg:
    """One cargo command of the wasm lint job: what it compiles, where."""

    loc: str
    line: str
    package: tuple[str, ...]
    target: str
    features: frozenset[str]
    no_default_features: bool
    all_features: bool
    all_targets: bool


def _package_defaults(repo: str, errors: list[str]) -> dict[str, frozenset[str]] | None:
    """Each workspace member's `[features].default`, keyed by package name;
    None (with the reason in `errors`) when the workspace cannot be read."""
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    ws = top.get("workspace") if isinstance(top, dict) else None
    dirs = ws.get("members") if isinstance(ws, dict) else None
    if not isinstance(dirs, list) or not all(isinstance(d, str) for d in dirs):
        errors.append("check 25: the root Cargo.toml needs a literal `[workspace] members` list; refused")
        return None
    out: dict[str, frozenset[str]] = {}
    for d in dirs:
        doc = _load_toml(os.path.join(repo, d, "Cargo.toml"))
        pkg = doc.get("package") if isinstance(doc, dict) else None
        name = pkg.get("name") if isinstance(pkg, dict) else None
        if not isinstance(name, str):
            errors.append(f"check 25: {d}/Cargo.toml names no package; refused")
            return None
        feats = doc.get("features") if isinstance(doc, dict) else None
        default = feats.get("default", []) if isinstance(feats, dict) else []
        out[name] = frozenset(_str_list(default))
    return out


def _wasm_effective(leg: _WasmLeg | claims_table.Cell, defaults: dict[str, frozenset[str]]) -> frozenset[str] | None:
    """The features a command or cell switches on, its package's defaults
    included unless `--no-default-features`; None for `--all-features`."""
    if isinstance(leg, claims_table.Cell):
        return leg.features | defaults.get(leg.package, frozenset())
    if leg.all_features:
        return None
    base = frozenset() if leg.no_default_features else frozenset().union(*(defaults.get(p, frozenset()) for p in leg.package))
    return leg.features | base


def _wasm_clippy_tail(line: str) -> list[str] | None:
    """The words after the first `--` of `line`, or None when it has none."""
    words = line.split(" ")
    return words[words.index("--") + 1 :] if "--" in words else None


def check_wasm_clippy_legs(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 25 (see the module docstring)."""
    root = wfs.root
    repo = os.path.dirname(root)
    cells = claims_table.load_cells(os.path.join(root, *TEST_CLAIMS))
    if isinstance(cells, str):
        errors.append(f"check 25: {cells}; refused")
        return
    defaults = _package_defaults(repo, errors)
    if defaults is None:
        return
    job: dict | None = None
    for wf in wfs.workflows:
        if wf.fname != "ci.yml":
            continue
        for wj in wf.jobs:
            if wj.job_id == WASM_LINT_JOB:
                job = wj.raw
    if job is None:
        errors.append(f"check 25: ci.yml has no `{WASM_LINT_JOB}` job to lint the wasm32 floor; refused")
        return
    if job.get("continue-on-error", False) is not False:
        errors.append(f"check 25: ci.yml job {WASM_LINT_JOB!r} carries `continue-on-error`, so a red lint leg passes; refused")
    builds: list[_WasmLeg] = []
    clippies: list[_WasmLeg] = []
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    for i, st in enumerate(steps):
        run = st.get("run") if isinstance(st, dict) else None
        if not isinstance(run, str):
            continue
        loc = f"ci.yml: job {WASM_LINT_JOB!r} step {i}"
        found = [f for text in _shell_texts(run) for f in cargo_invocation.in_shell(text, "")]
        for f in found:
            inv = f.invocation
            if isinstance(inv, str):
                if "wasm32" in f.line:
                    errors.append(f"check 25: {loc} runs `{f.line}`, which this check cannot read: {inv}; refused")
                continue
            if inv.subcommand not in ("build", "clippy") or not (inv.target or "").startswith("wasm32"):
                continue
            sel = inv.selection
            leg = _WasmLeg(
                loc, f.line, tuple(sorted(inv.packages)), inv.target or "", inv.features, inv.no_default_features,
                inv.all_features,
                isinstance(sel, cargo_invocation.ExplicitTargets) and sel.lib and sel.all_tests,
            )
            if inv.subcommand == "build":
                builds.append(leg)
                continue
            why = None
            if _wasm_clippy_tail(f.line) != _WASM_CLIPPY_TAIL:
                why = f"passes {_wasm_clippy_tail(f.line)!r} after `--`; a lint leg passes exactly `-- -D warnings`"
            elif len(found) != 1 or run.strip() != f.line:
                why = "is not the step's whole `run:`; another command could mask its exit"
            elif st.get("continue-on-error", False) is not False:
                why = "carries `continue-on-error`, so a red lint leg passes"
            elif "if" in st and st["if"] not in _CLAIM_STEP_GUARDS:
                why = f"carries `if: {st['if']}`; only the release-only guard may skip a lint leg"
            elif "env" in st:
                why = "carries `env:`, which can cap or retarget the lints it denies"
            if why is not None:
                errors.append(f"check 25: {loc} `{f.line}` {why}; refused")
                continue
            clippies.append(leg)
    for cell in cells:
        want = _wasm_effective(cell, defaults)
        if not any(
            c.package == (cell.package,) and c.target == cell.platform and c.all_targets
            and _wasm_effective(c, defaults) == want
            for c in clippies
        ):
            errors.append(
                f"check 25: test cell {' '.join(cell.key)} {sorted(cell.features)} has no "
                f"`cargo clippy -p {cell.package} --target {cell.platform} … --all-targets -- -D warnings` leg "
                f"with its feature set in ci.yml job {WASM_LINT_JOB!r}; refused"
            )
    for b in builds:
        if not any(
            c.package == b.package and c.target == b.target and c.features == b.features
            and c.no_default_features == b.no_default_features and c.all_features == b.all_features
            for c in clippies
        ):
            errors.append(
                f"check 25: {b.loc} `{b.line}` has no `cargo clippy` leg with its package, target and "
                "features passing `-- -D warnings` in the same job; refused"
            )


# Check 23: the release workflow's jobs and the ci.yml jobs that check them.
RELEASE_WORKFLOW = "release.yml"
RELEASE_NATIVE_JOB = "build"
RELEASE_FREEBSD_JOB = "build-freebsd"
RELEASE_PUBLISH_JOB = "release"
CI_RELEASE_NATIVE_JOB = "release-targets-run"
# The workflow that checks, nightly and on dispatch, the release targets the
# merge queue does not, and its two jobs.
MANUAL_RELEASE_WORKFLOW = "release-targets.yml"
MANUAL_RELEASE_NATIVE_JOB = "release-targets-native"
MANUAL_RELEASE_FREEBSD_JOB = "release-targets-freebsd"
# The runner-label prefix of a Linux release leg: every one stays in ci.yml's
# merge-queue job, never in `MANUAL_RELEASE_WORKFLOW`.
_LINUX_RUNNER_PREFIX = "ubuntu-"
_TOOLCHAIN_ACTION = "./.github/actions/rust-toolchain-pinned"
# The one step both native jobs run between their checkout and their cargo
# command: the toolchain and the musl tools.
RELEASE_TARGET_ACTION = "./.github/actions/release-target-toolchain"
# The one action every CI apt package install runs (check 27).
APT_INSTALL_ACTION = "./.github/actions/apt-install"
_RELEASE_EXPECTED = re.compile(r'expected="([^"]*)"')
# The release feature and packages live in `release_build` (check 28 and
# `supply_chain_scope.py` read the same names). The cargo command's argv is
# the one copy every pinned cargo line is built from; only the verb (`check`
# in ci.yml, `build` in release.yml) and the native jobs' `--target` differ.
RELEASE_FEATURE = release_build.RELEASE_FEATURE
_RELEASE_CARGO_FLAGS = f"--release --locked --features {RELEASE_FEATURE}"
_RELEASE_PACKAGES = release_build.package_args()
# The job that parses the release tag, and the one `ref` a release build
# checks out: the tag it parsed. ci.yml checks the tree under test instead.
RELEASE_TAG_JOB = "resolve-tag"
RELEASE_CHECKOUT_REF = "${{ needs.resolve-tag.outputs.tag }}"
_CHECKOUT_ACTION = "actions/checkout"
_MATRIX_TARGET = "${{ matrix.target }}"
# The one shell a release-target job's `run` steps name: a step left to the
# runner's default runs PowerShell on Windows, and `cmd` continues a line
# with `^`, which no scan below joins.
_RELEASE_TARGET_SHELL = "bash"
# Remote actions the pinned steps run, matched exactly (owner, repo and the
# 40-hex commit, case included): a case variant is another spelling no pin
# names, so it is refused rather than read.
_VM_ACTION_RE = re.compile(r"vmactions/freebsd-vm@[0-9a-f]{40}")
_DTOLNAY_PIN_RE = re.compile(r"dtolnay/rust-toolchain@[0-9a-f]{40}")
# The FreeBSD VM step's inputs but `run`.
_VM_PRELUDE = {"disable-cache": cache_keys.VM_CACHE_OFF, "prepare": "pkg install -y rust"}
# A matrix `os` or `target`: a runner label or a target triple, nothing a
# shell or an expression can read as syntax.
_MATRIX_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_MATRIX_EXT_RE = re.compile(r"(?:\.exe)?")
# The keys each side's matrix legs carry: release.yml's `artifact` and `ext`
# are read only by its packaging steps, after the cargo command.
_CI_LEG_KEYS = frozenset({"os", "target"})
_RELEASE_LEG_KEYS = frozenset({"os", "target", "artifact", "ext"})
# The job keys a release-target job may hold; every other key (`env`,
# `defaults`, `container`, `services`, `permissions`, `continue-on-error`,
# ..) is refused, since each changes what the cargo command runs or lets the
# job succeed without it. `needs` and `if` place the job (check 11 governs
# ci.yml's); `runs-on` is pinned below.
_NATIVE_JOB_KEYS = frozenset({"name", "needs", "if", "timeout-minutes", "strategy", "runs-on", "steps"})
_FREEBSD_JOB_KEYS = _NATIVE_JOB_KEYS - {"strategy"}
_NATIVE_RUNS_ON = "${{ matrix.os }}"
_FREEBSD_RUNS_ON = "ubuntu-latest"
# The workflow keys that cannot reach a job's cargo command: the trigger,
# the token scope and run grouping, the display names, and the jobs checked
# one by one. `env` is held to `ALLOWED_ENV_DIFFERENCES`; any other key
# (`defaults`, ..) is refused.
_RELEASE_TARGET_WORKFLOW_KEYS = frozenset({"name", "run-name", "on", True, "permissions", "concurrency", "jobs", "env"})


def _release_cargo_line(verb: str, native: bool) -> str:
    """The one cargo line a release-target job runs, quotes as written: bash
    splits and globs `$TARGET`, never `"$TARGET"`."""
    target = ' --target "$TARGET"' if native else ""
    return f"cargo {verb} {_RELEASE_CARGO_FLAGS}{target} {_RELEASE_PACKAGES}"


# The body of `_TOOLCHAIN_ACTION`, which `RELEASE_TARGET_ACTION` runs first:
# its `run` texts line for line, its remote action and its inputs.
_TOOLCHAIN_CHANNEL_RUN = (
    "set -euo pipefail",
    'file="rust-toolchain.toml"',
    'if [[ ! -f "$file" ]]; then',
    '  echo "::error::${file} not found; cannot determine the pinned toolchain." >&2',
    "  exit 1",
    "fi",
    "channel=\"$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*\"([^\"]+)\".*/\\1/p' \"$file\" | head -n1)\"",
    'if [[ -z "$channel" ]]; then',
    "  echo \"::error::No 'channel = \\\"...\\\"' line in ${file}; cannot determine the pinned toolchain.\" >&2",
    "  exit 1",
    "fi",
    'echo "Pinned toolchain channel: ${channel}"',
    'echo "channel=${channel}" >> "$GITHUB_OUTPUT"',
)
# `rust-toolchain-pinned`'s last step: every rustup-installed toolchain but
# the one just pinned, so `Swatinem/rust-cache` hashes exactly one `rustc -vV`.
_REMOVE_STRAY_TOOLCHAINS_RUN = (
    "set -euo pipefail",
    'pinned="$PINNED_CHANNEL"',
    "while IFS= read -r installed; do",
    '  [[ -z "$installed" ]] && continue',
    '  case "$installed" in',
    '    "$pinned"|"${pinned}-"*) continue ;;',
    "  esac",
    '  echo "Removing stray pre-installed toolchain: ${installed}"',
    '  rustup toolchain uninstall "$installed"',
    "done < <(rustup toolchain list | awk '{print $1}')",
)
# The body of `APT_INSTALL_ACTION`, which `RELEASE_TARGET_ACTION` runs on a
# musl target: its `run` text line for line.
_APT_INSTALL_RUN = (
    'set -euo pipefail',
    'export LC_ALL=C',
    'if [[ "$APT_PACKAGES" == *$\'\\n\'* ]]; then',
    '  echo "::error::apt-install: packages must be one line" >&2',
    '  exit 1',
    'fi',
    'read -r -a packages <<< "$APT_PACKAGES"',
    'if [[ ${#packages[@]} -eq 0 ]]; then',
    '  echo "::error::apt-install: no package named" >&2',
    '  exit 1',
    'fi',
    'for package in "${packages[@]}"; do',
    '  if [[ ! "$package" =~ ^[a-z0-9][a-z0-9.+:-]*$ ]]; then',
    '    echo "::error::apt-install: \'${package}\' is not a Debian package name" >&2',
    '    exit 1',
    '  fi',
    'done',
    'install_flags=(-y)',
    'archive_flags=()',
    'declare -A listed=()',
    'uri_line="^\'[^\']+\' ([A-Za-z0-9][A-Za-z0-9.+~%_-]*[.]deb) ([0-9]+) ([A-Za-z0-9-]+):([0-9a-f]+)$"',
    'case "$APT_NO_RECOMMENDS" in',
    '  true) install_flags+=(--no-install-recommends) ;;',
    '  false) ;;',
    '  *)',
    '    echo "::error::apt-install: no-install-recommends must be true or false" >&2',
    '    exit 1',
    '    ;;',
    'esac',
    'if [[ ! "${RUNNER_TEMP:-}" =~ ^(/[A-Za-z0-9._-]+)+$ || ! -d "$RUNNER_TEMP" ]]; then',
    '  echo "::error::apt-install: RUNNER_TEMP must be an existing absolute directory to hold the Ubuntu source list and the signed archive listing" >&2',
    '  exit 1',
    'fi',
    'main_list=/etc/apt/sources.list',
    'part_list=/etc/apt/sources.list.d/ubuntu.sources',
    'if [[ ! -f "$main_list" && ! -f "$part_list" ]]; then',
    '  echo "::error::apt-install: neither ${main_list} nor ${part_list} exists, so there is no Ubuntu source to install from" >&2',
    '  exit 1',
    'fi',
    'if [[ -n "$APT_ARCHIVES" ]]; then',
    '  if [[ ! "$APT_ARCHIVES" =~ ^(/[A-Za-z0-9._-]+)+$ || "$APT_ARCHIVES/" == */../* || "$APT_ARCHIVES/" == */./* ]]; then',
    '    echo "::error::apt-install: archives must be an absolute directory with no . or .. segment" >&2',
    '    exit 1',
    '  fi',
    '  mkdir -p "$APT_ARCHIVES"',
    '  archive_flags=(-o "Dir::Cache::archives=$APT_ARCHIVES")',
    '  listing_dir="$(mktemp -d -p "$RUNNER_TEMP" apt-listing.XXXXXX)"',
    '  mkdir "$listing_dir/partial"',
    '  listing="$listing_dir/uris"',
    'fi',
    'sources_dir="$(mktemp -d -p "$RUNNER_TEMP" apt-sources.XXXXXX)"',
    'mkdir "$sources_dir/parts"',
    'if [[ -f "$main_list" ]]; then',
    '  ln -s -- "$main_list" "$sources_dir/sources.list"',
    'fi',
    'if [[ -f "$part_list" ]]; then',
    '  ln -s -- "$part_list" "$sources_dir/parts/ubuntu.sources"',
    'fi',
    'apt_opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o "Dir::Etc::sourcelist=$sources_dir/sources.list" -o "Dir::Etc::sourceparts=$sources_dir/parts" -o APT::Get::List-Cleanup=false)',
    'mirrors=("" archive.ubuntu.com mirrors.edge.kernel.org)',
    "source_host='://([A-Za-z0-9.-]*\\.)?(archive|security)\\.ubuntu\\.com/'",
    'deadline=$((SECONDS + 900))',
    'for attempt in 1 2 3; do',
    '  mirror="${mirrors[attempt - 1]}"',
    '  if [[ -n "$mirror" ]]; then',
    '    repointed=0',
    '    for list in /etc/apt/apt-mirrors.txt "$main_list" "$part_list"; do',
    '      if [[ -f "$list" ]] && grep -qE "$source_host" "$list"; then',
    '        sudo sed -i -E "s#${source_host}#://${mirror}/#g" "$list"',
    '        echo "apt attempt $attempt repoints $list to $mirror"',
    '        repointed=$((repointed + 1))',
    '      fi',
    '    done',
    '    if ((repointed == 0)); then',
    '      found=()',
    '      for list in /etc/apt/apt-mirrors.txt "$main_list" "$part_list"; do',
    '        if [[ -f "$list" ]]; then',
    '          found+=("$list")',
    '        fi',
    '      done',
    '      hosts=""',
    '      if ((${#found[@]} > 0)); then',
    '        hosts="$(grep -ohE \'://[A-Za-z0-9.-]+\' -- "${found[@]}" | cut -c4- | sort -u | sed -n \'1,8p\' | paste -sd \' \' -)" || hosts=""',
    '      fi',
    '      echo "::warning::apt-install: attempt $attempt found no Ubuntu archive or security source to repoint (source hosts: ${hosts:-none}), so it retries the same mirrors"',
    '    fi',
    '  fi',
    '  failed=""',
    '  for stage in configure update verify install; do',
    '    left=$((deadline - SECONDS))',
    '    if ((left <= 0)); then',
    '      echo "::error::apt-install: the 15 minute install budget is spent" >&2',
    '      exit 1',
    '    fi',
    '    if ((left > 360)); then',
    '      left=360',
    '    fi',
    '    case "$stage" in',
    '      configure) sudo timeout -k 30 "$left" dpkg --configure -a || failed="$stage" ;;',
    '      update) sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" update || failed="$stage" ;;',
    '      verify)',
    '        if [[ -n "$APT_ARCHIVES" ]]; then',
    '          sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" "${install_flags[@]}" -o Acquire::ForceHash=SHA256 -o "Dir::Cache::archives=$listing_dir" --print-uris install "${packages[@]}" > "$listing" || failed="$stage"',
    '        fi',
    '        ;;',
    '      install) sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" "${install_flags[@]}" "${archive_flags[@]}" install "${packages[@]}" || failed="$stage" ;;',
    '    esac',
    '    if [[ -n "$failed" ]]; then',
    '      break',
    '    fi',
    '    if [[ "$stage" == verify && -n "$APT_ARCHIVES" ]]; then',
    '      listed=()',
    '      unparsed=0',
    '      while IFS= read -r line; do',
    '        if [[ "$line" != "\'"* ]]; then',
    '          continue',
    '        fi',
    '        if [[ ! "$line" =~ $uri_line ]]; then',
    '          unparsed=$((unparsed + 1))',
    '          continue',
    '        fi',
    '        name="${BASH_REMATCH[1]}"',
    '        entry="${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[4]}"',
    '        if [[ -n "${listed[$name]+set}" && "${listed[$name]}" != "$entry" ]]; then',
    '          entry="conflict"',
    '        fi',
    '        listed["$name"]="$entry"',
    '      done < "$listing"',
    '      if ((unparsed > 0)); then',
    '        echo "::warning::apt-install: ${unparsed} archive lines of the signed listing did not parse, so no cached copy of them is kept"',
    '      fi',
    '      kept=0',
    '      removed=0',
    '      shopt -s nullglob dotglob',
    '      cached=("$APT_ARCHIVES"/*)',
    '      shopt -u nullglob dotglob',
    '      for deb in "${cached[@]}"; do',
    '        name="${deb##*/}"',
    '        if [[ ! -L "$deb" ]] && { [[ "$name" == partial && -d "$deb" ]] || [[ "$name" == lock && -f "$deb" ]]; }; then',
    '          continue',
    '        fi',
    '        entry="${listed[$name]-}"',
    '        size=""',
    '        hash_type=""',
    '        digest=""',
    '        read -r size hash_type digest <<< "$entry" || true',
    '        sum=""',
    '        if [[ "$hash_type" == SHA256 && ${#digest} -eq 64 ]]; then',
    '          sum=sha256sum',
    '        elif [[ "$hash_type" == SHA512 && ${#digest} -eq 128 ]]; then',
    '          sum=sha512sum',
    '        fi',
    '        actual=""',
    '        if [[ -n "$sum" && -f "$deb" && ! -L "$deb" ]] && [[ "$(stat -c %s -- "$deb")" == "$size" ]]; then',
    '          actual="$("$sum" -- "$deb")" || actual=""',
    '        fi',
    '        if [[ -n "$actual" && "${actual%% *}" == "$digest" ]]; then',
    '          kept=$((kept + 1))',
    '          continue',
    '        fi',
    '        if [[ -d "$deb" && ! -L "$deb" ]]; then',
    '          echo "::error::apt-install: a cached archive is a directory, so it cannot be removed" >&2',
    '          exit 1',
    '        fi',
    '        rm -f -- "$deb"',
    '        removed=$((removed + 1))',
    '        if [[ -n "$entry" ]]; then',
    '          echo "::warning::apt-install: cached ${name} does not match the signed index, so it is removed and fetched again"',
    '        fi',
    '      done',
    '      mkdir -p -- "$APT_ARCHIVES/partial"',
    '      echo "apt attempt $attempt keeps ${kept} cached archives the signed index lists and removes ${removed}"',
    '    fi',
    '  done',
    '  if [[ -z "$failed" ]]; then',
    '    exit 0',
    '  fi',
    '  echo "apt attempt $attempt failed at $failed or did not finish within its cap"',
    'done',
    'echo "::error::apt-install: every mirror failed within the install budget" >&2',
    'exit 1',
)


class _Pin:
    """A `uses:` or `with:` value matched by an exact pattern, not by equality."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.pattern = pattern


class _Lines:
    """A `run:` text pinned line for line: exactly these lines, one trailing
    newline aside, no line added, dropped or changed (a CR is a change)."""

    def __init__(self, lines: tuple[str, ...]) -> None:
        self.lines = lines


def _run_lines(text: str) -> list[str]:
    return text.removesuffix("\n").split("\n")


def _pin_refusal(value: object, pin: object, at: str) -> str | None:
    """Why `value` is not `pin` (a literal compared typed, a `_Pin`, a
    `_Lines`, or a mapping of these, key for key both ways), or None."""
    if isinstance(pin, _Pin):
        if isinstance(value, str) and pin.pattern.fullmatch(value):
            return None
        return f"{at} is {value!r}, which is not `{pin.pattern.pattern}`"
    if isinstance(pin, _Lines):
        if isinstance(value, str) and tuple(_run_lines(value)) == pin.lines:
            return None
        return f"{at} is {value!r}, which is not exactly {list(pin.lines)!r}"
    if isinstance(pin, dict):
        if not isinstance(value, dict):
            return f"{at} is {value!r}, which is not a mapping"
        keys = {(type(k), k) for k in value}
        want = {(type(k), k) for k in pin}
        if keys != want:
            extra = sorted(str(k) for _t, k in keys - want)
            missing = sorted(str(k) for _t, k in want - keys)
            return f"{at} has keys {sorted(map(str, value))!r} (extra {extra!r}, missing {missing!r})"
        for k, sub in pin.items():
            why = _pin_refusal(value[k], sub, f"{at}.{k}")
            if why is not None:
                return why
        return None
    if _same_value(value, pin):
        return None
    return f"{at} is {value!r}, which must be exactly {pin!r}"


def _step_pin_refusal(step: object, pin: dict, at: str) -> str | None:
    """`step` is `pin` but for a literal `name` holding no expression."""
    if not isinstance(step, dict):
        return f"{at} is {step!r}, which is not a step mapping"
    name = step.get("name")
    if "name" in step and not (isinstance(name, str) and "${{" not in name):
        return f"{at}.name is {name!r}, which must be a literal string"
    return _pin_refusal({k: v for k, v in step.items() if k != "name"}, pin, at)


def _pinned_step(step: object, pin: dict, at: str, why: str, errors: list[str]) -> bool:
    refusal = _step_pin_refusal(step, pin, at)
    if refusal is not None:
        errors.append(f"check 23: {refusal}: {why}; refused")
    return refusal is None


def _steps_of(job: dict) -> list[dict]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _only(items: list, where: str, what: str, errors: list[str]) -> object | None:
    """The one of `items`, else a refusal naming `what`."""
    if len(items) != 1:
        errors.append(f"check 23: {where} must have exactly one {what}, has {len(items)}")
        return None
    return items[0]


def _same_value(a: object, b: object) -> bool:
    """`a` and `b` are one value as GitHub reads it: the same type at every
    level, then equal. Python's `==` holds `1 == True` and `1 == 1.0`, which
    GitHub stringifies apart (`1`, `true`, `1.0`)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        b_keys = {(type(k), k): v for k, v in b.items()}
        return len(a) == len(b) and all(
            (type(k), k) in b_keys and _same_value(v, b_keys[(type(k), k)]) for k, v in a.items()
        )
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_value(x, y) for x, y in zip(a, b))
    return a == b


def _compare(what: str, ci_value: object, release_value: object, errors: list[str], checker: str = "ci.yml") -> None:
    if not _same_value(ci_value, release_value):
        errors.append(
            f"check 23: {checker}'s {what} is {ci_value!r} but release.yml's is {release_value!r}; "
            "they must be equal"
        )


def _is_checkout(step: dict) -> bool:
    return uses_action(step.get("uses"), _CHECKOUT_ACTION)


class _Side(enum.Enum):
    """The workflow a value of a release-target pair comes from."""

    CI = "ci.yml"
    MANUAL = MANUAL_RELEASE_WORKFLOW
    RELEASE = RELEASE_WORKFLOW


@dataclass(frozen=True)
class AllowedEnvDifference:
    """A workflow-level variable only one side sets, with one value, and why
    it cannot change what compiles."""

    side: _Side
    key: str
    value: str
    why: str


# The closed list of workflow `env` entries a release-target workflow sets:
# each side's workflow `env` is exactly its entries here, so a new variable
# must be named with its why, and an entry no longer set is refused.
ALLOWED_ENV_DIFFERENCES: tuple[AllowedEnvDifference, ...] = (
    AllowedEnvDifference(
        _Side.CI, "CARGO_TERM_COLOR", "always",
        "colours cargo's terminal output; it selects no code and no profile",
    ),
    AllowedEnvDifference(
        _Side.CI, "CARGO_INCREMENTAL", "0",
        "turns off the incremental cache, which `--release` already leaves off; it changes the build "
        "cache, never which code compiles or whether it does",
    ),
)


def _check_workflow_scope(side: _Side, doc: dict, errors: list[str]) -> None:
    """The workflow holds only the keys that cannot reach a job's cargo
    command, and its `env` is exactly its `ALLOWED_ENV_DIFFERENCES` entries."""
    for key in sorted(set(doc) - _RELEASE_TARGET_WORKFLOW_KEYS, key=str):
        errors.append(
            f"check 23: {side.value} has a workflow `{key}`, which reaches every release-target step; refused"
        )
    want = {a.key: a.value for a in ALLOWED_ENV_DIFFERENCES if a.side is side}
    env = doc.get("env", {})
    why = _pin_refusal(env, want, f"{side.value} workflow env")
    if why is not None:
        errors.append(
            f"check 23: {why}: a release-target workflow's `env` is exactly its ALLOWED_ENV_DIFFERENCES "
            "entries, each named with why it cannot change what compiles; refused"
        )


def _check_job_scope(job: dict, where: str, keys: frozenset[str], runs_on: str, errors: list[str]) -> None:
    for key in sorted(set(job) - keys, key=str):
        errors.append(
            f"check 23: {where} has a job `{key}`, which changes what its cargo command runs or lets the job "
            "succeed without it; refused"
        )
    if not _same_value(job.get("runs-on"), runs_on):
        errors.append(f"check 23: {where} runs on {job.get('runs-on')!r}; it must be exactly {runs_on!r}")
    steps = job.get("steps")
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        errors.append(f"check 23: {where}'s `steps` must be a list of step mappings; refused")


def _matrix_legs(job: dict, where: str, keys: frozenset[str], errors: list[str]) -> dict[str, dict] | None:
    """`job`'s `strategy.matrix.include` legs keyed by target: each leg holds
    exactly `keys`, every value a string of its grammar."""
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    include = matrix.get("include") if isinstance(matrix, dict) else None
    if (
        not isinstance(strategy, dict)
        or not set(strategy) <= {"fail-fast", "matrix"}
        or not isinstance(strategy.get("fail-fast", False), bool)
        or not isinstance(matrix, dict)
        or set(matrix) != {"include"}
        or not isinstance(include, list)
        or not all(isinstance(leg, dict) for leg in include)
    ):
        errors.append(
            f"check 23: {where} must have a `strategy` of a boolean `fail-fast` and a matrix of only an "
            "`include` list of mappings; refused"
        )
        return None
    legs: dict[str, dict] = {}
    for leg in include:
        if set(leg) != keys or not all(isinstance(v, str) for v in leg.values()):
            errors.append(
                f"check 23: {where}: a matrix leg must hold exactly {sorted(keys)!r}, each a literal string, "
                f"and is {leg!r}; refused"
            )
            return None
        bad = sorted(
            k for k, v in leg.items() if not (_MATRIX_EXT_RE if k == "ext" else _MATRIX_WORD_RE).fullmatch(v)
        )
        if bad:
            errors.append(
                f"check 23: {where}: matrix leg {leg!r} has {bad!r} outside the runner-label and target-triple "
                "grammar, which a step could read as shell or expression syntax; refused"
            )
            return None
        target = leg["target"]
        if target in legs:
            errors.append(f"check 23: {where}: target {target!r} appears in more than one leg")
            return None
        legs[target] = leg
    return legs


def _checkout_pin(side: _Side) -> dict:
    """The first step of every release-target job: a commit-pinned checkout,
    of exactly the parsed tag on release.yml's side and of the tree under test
    on ci.yml's."""
    pin: dict = {"uses": _Pin(_CHECKOUT_PIN)}
    if side is _Side.RELEASE:
        pin["with"] = {"ref": RELEASE_CHECKOUT_REF}
    return pin


def _check_tag_need(job: dict, where: str, errors: list[str]) -> None:
    """release.yml's checkout reads the tag `RELEASE_TAG_JOB` parsed; without
    the `needs` the expression reads empty and the checkout falls back to the
    event's ref, a branch on a dispatch."""
    needs = job.get("needs")
    if not (needs == RELEASE_TAG_JOB or (isinstance(needs, list) and RELEASE_TAG_JOB in needs)):
        errors.append(f"check 23: {where} must need `{RELEASE_TAG_JOB}`, whose tag its checkout builds; refused")


def _native_pins(side: _Side) -> tuple[dict, dict, dict]:
    verb = "build" if side is _Side.RELEASE else "check"
    return (
        _checkout_pin(side),
        {"uses": RELEASE_TARGET_ACTION, "with": {"target": _MATRIX_TARGET}},
        {
            "shell": _RELEASE_TARGET_SHELL,
            "env": {"TARGET": _MATRIX_TARGET},
            "run": _Lines((_release_cargo_line(verb, native=True),)),
        },
    )


def _check_native_job(side: _Side, job: dict, where: str, errors: list[str]) -> None:
    """The job's first three steps are exactly its checkout, the shared
    `RELEASE_TARGET_ACTION` and its one cargo line; ci.yml's job runs nothing
    else."""
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    pins = _native_pins(side)
    whys = (
        "a release-target job's first step is its one checkout, of the tag on release.yml's side",
        f"the second step is exactly `uses: {RELEASE_TARGET_ACTION}` with `target: {_MATRIX_TARGET}`, "
        "so nothing runs between the checkout and the shared step",
        "the third step runs exactly the job's one cargo line under bash, so nothing runs between the shared "
        "step and the cargo command",
    )
    for n, (pin, why) in enumerate(zip(pins, whys), start=1):
        step = steps[n - 1] if len(steps) >= n else None
        _pinned_step(step, pin, f"{where} step {n}", why, errors)
    if side is not _Side.RELEASE and len(steps) != len(pins):
        errors.append(
            f"check 23: {where} has {len(steps)} steps; it runs exactly the checkout, the shared step and the "
            "cargo line, and nothing after them; refused"
        )


def _vm_pin(side: _Side, run: object) -> dict:
    return {"uses": _Pin(_VM_ACTION_RE), "with": {**_VM_PRELUDE, "run": run}}


def _check_freebsd_job(side: _Side, job: dict, where: str, errors: list[str]) -> str | None:
    """The job's first two steps are exactly its checkout and the FreeBSD VM
    step, whose `run` is exactly the cargo line on ci.yml's side and opens
    with it on release.yml's; ci.yml's job runs nothing else. The VM step's
    `uses`, or None."""
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    first = steps[0] if steps else None
    _pinned_step(first, _checkout_pin(side), f"{where} step 1", "a release-target job's first step is its one checkout, of the tag on release.yml's side", errors)
    vm = steps[1] if len(steps) >= 2 else None
    line = _release_cargo_line("build" if side is _Side.RELEASE else "check", native=False)
    run: object = _Lines((line,))
    if side is _Side.RELEASE and isinstance(vm, dict) and isinstance(vm.get("with"), dict):
        text = vm["with"].get("run")
        if isinstance(text, str) and _run_lines(text)[:1] == [line]:
            run = text
    ok = _pinned_step(
        vm,
        _vm_pin(side, run),
        f"{where} step 2",
        f"the second step is exactly the FreeBSD VM step with {_VM_PRELUDE!r}, its `run` opening with "
        f"`{line}` (and only that on ci.yml's side)",
        errors,
    )
    if side is not _Side.RELEASE and len(steps) != 2:
        errors.append(
            f"check 23: {where} has {len(steps)} steps; it runs exactly the checkout and the VM step, and "
            "nothing after them; refused"
        )
    return vm.get("uses") if ok and isinstance(vm, dict) else None


def _local_composite(uses: str, repo: str, where: str, depth: int, errors: list[str]) -> tuple[dict, list[dict]] | None:
    """The document and step mappings of the local composite action `uses`
    names, or None (refused) when it nests past `LOCAL_ACTION_DEPTH_LIMIT`
    levels or cannot be read as a composite of step mappings."""
    rel = posixpath.normpath(uses.split("@", 1)[0][2:])
    found = [os.path.join(repo, rel, n) for n in ("action.yml", "action.yaml") if os.path.isfile(os.path.join(repo, rel, n))]
    if depth >= LOCAL_ACTION_DEPTH_LIMIT or len(found) != 1:
        why = "nests local actions too deep" if found else "has no single action.yml/action.yaml"
        _refuse_once(errors, f"check 23: {where}: local action {uses!r} {why}, so what it runs cannot be read; refused")
        return None
    try:
        doc = _read_action(found[0])
    except (OSError, yaml.YAMLError) as e:
        _refuse_once(errors, f"check 23: {where}: local action {uses!r} is unreadable ({e}); refused")
        return None
    runs = doc.get("runs") if isinstance(doc, dict) else None
    steps = runs.get("steps") if isinstance(runs, dict) and runs.get("using") == "composite" else None
    if not isinstance(steps, list) or not all(isinstance(st, dict) for st in steps):
        _refuse_once(errors, f"check 23: {where}: local action {uses!r} is not a composite of step mappings; refused")
        return None
    return doc, steps


def _refuse_once(errors: list[str], message: str) -> None:
    """Several scans read the same local action; its refusal is listed once."""
    if message not in errors:
        errors.append(message)


# The pinned body of each local action the pinned steps run: its inputs
# (descriptions aside) and its steps (names aside). An action outside this
# table is never reached before a cargo command.
_LOCAL_ACTION_PINS: dict[str, tuple[dict, list[dict]]] = {
    RELEASE_TARGET_ACTION: (
        {"target": {"required": True}},
        [
            {"uses": _TOOLCHAIN_ACTION, "with": {"targets": "${{ inputs.target }}"}},
            {"if": "contains(inputs.target, 'musl')", "uses": APT_INSTALL_ACTION, "with": {"packages": "musl-tools"}},
        ],
    ),
    APT_INSTALL_ACTION: (
        {
            "packages": {"required": True},
            "archives": {"required": False, "default": ""},
            "no-install-recommends": {"required": False, "default": "false"},
        },
        [
            {
                "shell": _RELEASE_TARGET_SHELL,
                "env": {
                    "APT_PACKAGES": "${{ inputs.packages }}",
                    "APT_ARCHIVES": "${{ inputs.archives }}",
                    "APT_NO_RECOMMENDS": "${{ inputs.no-install-recommends }}",
                },
                "run": _Lines(_APT_INSTALL_RUN),
            },
        ],
    ),
    _TOOLCHAIN_ACTION: (
        {"components": {"required": False, "default": ""}, "targets": {"required": False, "default": ""}},
        [
            {"id": "channel", "shell": _RELEASE_TARGET_SHELL, "run": _Lines(_TOOLCHAIN_CHANNEL_RUN)},
            {
                "uses": _Pin(_DTOLNAY_PIN_RE),
                "with": {
                    "toolchain": "${{ steps.channel.outputs.channel }}",
                    "components": "${{ inputs.components }}",
                    "targets": "${{ inputs.targets }}",
                },
            },
            {"shell": _RELEASE_TARGET_SHELL, "run": _Lines(("rustc --version",))},
            {
                "shell": _RELEASE_TARGET_SHELL,
                "env": {"PINNED_CHANNEL": "${{ steps.channel.outputs.channel }}"},
                "run": _Lines(_REMOVE_STRAY_TOOLCHAINS_RUN),
            },
        ],
    ),
}
_ACTION_TOP_KEYS = frozenset({"name", "description", "inputs", "runs"})


def _check_local_action_pins(repo: str, errors: list[str]) -> None:
    """Every local action a pinned step runs is exactly its
    `_LOCAL_ACTION_PINS` body: the toolchain, cache and musl steps, and
    nothing else, before any release-target cargo command."""
    for uses in _LOCAL_ACTION_PINS:
        _check_local_action_pin(uses, repo, errors)


def _check_local_action_pin(uses: str, repo: str, errors: list[str]) -> None:
    """The local action `uses` is exactly its `_LOCAL_ACTION_PINS` body."""
    inputs_pin, steps_pin = _LOCAL_ACTION_PINS[uses]
    where = f"local action {uses!r}"
    got = _local_composite(uses, repo, where, 0, errors)
    if got is not None:
        doc, steps = got
        for key in sorted(set(doc) - _ACTION_TOP_KEYS, key=str):
            errors.append(f"check 23: {where} has a top-level `{key}`, which no pin names; refused")
        if not _same_value(doc.get("runs"), {"using": "composite", "steps": steps}):
            errors.append(f"check 23: {where}'s `runs` must hold only `using: composite` and `steps`; refused")
        inputs = doc.get("inputs")
        bare = (
            {k: {f: v for f, v in spec.items() if f != "description"} if isinstance(spec, dict) else spec for k, spec in inputs.items()}
            if isinstance(inputs, dict)
            else inputs
        )
        why = _pin_refusal(bare, inputs_pin, f"{where} inputs (descriptions aside)")
        if why is not None:
            errors.append(f"check 23: {why}; refused")
        if len(steps) != len(steps_pin):
            errors.append(
                f"check 23: {where} has {len(steps)} steps where its pin has {len(steps_pin)}: a step no pin "
                "names runs before the cargo command; refused"
            )
        for n, (step, pin) in enumerate(zip(steps, steps_pin), start=1):
            _pinned_step(step, pin, f"{where} step {n}", "a pinned local action runs exactly its pinned steps", errors)


@dataclass(frozen=True)
class _JobStep:
    """A step a job runs: one of its own (`top` is its 1-based number) or one
    of a local composite action that step uses, at any depth (`top` is the
    number of the job step that uses it)."""

    top: int
    where: str
    step: dict
    in_action: bool


def _job_steps(job: dict, where: str, repo: str, errors: list[str]) -> list[_JobStep]:
    """Every step `job` runs, its local actions' steps included."""
    out: list[_JobStep] = []

    def walk(uses: object, top: int, swhere: str, depth: int) -> None:
        if not (isinstance(uses, str) and uses.startswith("./")):
            return
        got = _local_composite(uses, repo, swhere, depth, errors)
        for n, st in enumerate(got[1] if got else [], start=1):
            inner = f"{swhere} -> {uses} step {n}"
            out.append(_JobStep(top, inner, st, True))
            walk(st.get("uses"), top, inner, depth + 1)

    for n, st in enumerate(_steps_of(job), start=1):
        swhere = f"{where} step {n}"
        out.append(_JobStep(n, swhere, st, False))
        walk(st.get("uses"), n, swhere, 0)
    return out


def _check_checkouts(job: dict, where: str, repo: str, errors: list[str]) -> None:
    """The first step is the job's only checkout: a second one, anywhere in
    the job or in a local action it uses (`uses:` read with owner and repo
    case-folded, as GitHub reads them), replaces the tree the job built or
    ships."""
    for js in _job_steps(job, where, repo, errors):
        if (js.top != 1 or js.in_action) and _is_checkout(js.step):
            errors.append(
                f"check 23: {js.where} runs `{js.step.get('uses')}`, a second checkout: it can replace the tree "
                "the job builds, and the first step is the job's only checkout; refused"
            )


def _check_shells(job: dict, where: str, repo: str, errors: list[str]) -> None:
    """Every `run` step of `job`, its local actions' included, names `shell:
    bash`, the shell the run-text scans read."""
    for js in _job_steps(job, where, repo, errors):
        if "run" in js.step and js.step.get("shell") != _RELEASE_TARGET_SHELL:
            errors.append(
                f"check 23: {js.where} runs under `shell: {js.step.get('shell')!r}`, which the run-text scans "
                f"do not read as written; it must name `shell: {_RELEASE_TARGET_SHELL}`; refused"
            )


# A line continuation the shell removes before it reads a name: bash's
# backslash-newline, pwsh's backtick-newline, either with a CR before the
# newline. `car\` + newline + `go` is `cargo` to bash.
_LINE_CONTINUATION_RE = re.compile(r"[\\`]\r?\n")
_SHELL_WORD_TEXT_RE = re.compile(r"[ \t;&|()\n`]")
_EXPRESSION_RE = re.compile(r"\$\{\{.*?\}\}", re.S)
# A build run outside the one pinned cargo line: after it, either can
# rebuild the artifact the job ships.
_REBUILDERS = frozenset({"cargo", "rustc"})


def _scanned_texts(text: str) -> tuple[str, ...]:
    """`text` as the name scans read it: as written and, when it differs,
    with every line continuation removed. Removing one where the shell would
    not (inside single quotes) only adds a text to scan, never drops one."""
    joined = _LINE_CONTINUATION_RE.sub("", text)
    return (text,) if joined == text else (text, joined)


def _word_re(names: frozenset[str]) -> re.Pattern[str]:
    """`names` as words of a text (`.exe` allowed after one), never part of
    a path component, a hyphenated or an underscored name: `~/.cargo/bin`
    and `CARGO_HOME` name no `cargo`; `cargo-zigbuild` does."""
    alt = "|".join(re.escape(n) for n in sorted(names))
    return re.compile(rf"(?<![A-Za-z0-9_.-])(?:{alt})(?:\.exe)?(?![A-Za-z0-9_])", re.IGNORECASE)


def _named_commands(text: str, names: frozenset[str], depth: int = 0) -> set[str]:
    """Which of `names` `text` can run, read two ways: as words of the text
    (as written and continuations joined) and as the shell reads it (quotes
    removed, so `c""argo` is `cargo`), every word of every command, the text
    of a quoted word that holds shell syntax (an `sh -c` body, an `echo .. |
    sh` feed) and of a here-document read again as shell, to
    `cargo_invocation.NESTING_LIMIT` levels. Past that limit every name is
    reported, so the caller refuses."""
    if depth > cargo_invocation.NESTING_LIMIT:
        return set(names)
    found = {m.group(0).casefold().removesuffix(".exe") for t in _scanned_texts(text) for m in _word_re(names).finditer(t)}
    joined = _EXPRESSION_RE.sub("$GITHUB_EXPRESSION", _scanned_texts(text)[-1])
    for body in (joined, *shell_lex.heredoc_bodies(joined)):
        for cmd in shell_lex.split_commands(body):
            for word in cmd.words:
                base = posixpath.basename(word).casefold().removesuffix(".exe")
                if base in names:
                    found.add(base)
                if _SHELL_WORD_TEXT_RE.search(word) and word != body:
                    found |= _named_commands(word, names, depth + 1)
    return {n for n in names if n.casefold() in found}


def _check_tail(job: dict, where: str, first_tail: int, vm_tail: str | None, repo: str, errors: list[str]) -> None:
    """Defence in depth over release.yml's steps after its cargo command
    (from step `first_tail`, and `vm_tail`, the VM `run` lines after the
    cargo line), which no pin holds: a `cargo` or `rustc` word, as written,
    continuations joined or as the shell reads it, is refused there."""
    texts: list[tuple[str, str]] = []
    if vm_tail is not None:
        texts.append((f"{where} step 2 with.run (after the cargo line)", vm_tail))
    for js in _job_steps(job, where, repo, errors):
        if js.top >= first_tail:
            body = {k: v for k, v in js.step.items() if k != "name"}
            texts.extend((f"{js.where} {label}", text) for label, text, _if in _string_scalars(body, js.where, errors))
    for at, text in texts:
        for name in sorted(_named_commands(text, _REBUILDERS)):
            errors.append(
                f"check 23: {at} runs `{name}` after the cargo command: a second build can rebuild what the job "
                "ships; refused"
            )


def check_release_target_parity(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 23 (see the module docstring)."""
    root = wfs.root
    repo = os.path.dirname(root)
    by_file = {wf.fname: wf for wf in wfs.workflows}
    jobs: dict[str, dict[str, dict]] = {}
    for fname, wanted in (
        ("ci.yml", (CI_RELEASE_NATIVE_JOB,)),
        (MANUAL_RELEASE_WORKFLOW, (MANUAL_RELEASE_NATIVE_JOB, MANUAL_RELEASE_FREEBSD_JOB)),
        (RELEASE_WORKFLOW, (RELEASE_NATIVE_JOB, RELEASE_FREEBSD_JOB, RELEASE_PUBLISH_JOB)),
    ):
        wf = by_file.get(fname)
        if wf is None:
            errors.append(f"check 23: .github/workflows/{fname} is missing; refused")
            return
        have = {wj.job_id: wj.raw for wj in wf.jobs}
        for job_id in wanted:
            if job_id not in have:
                errors.append(f"check 23: {fname} has no job {job_id!r}, which the release-target parity needs")
                return
        jobs[fname] = {job_id: have[job_id] for job_id in wanted}
    ci, manual, rel = jobs["ci.yml"], jobs[MANUAL_RELEASE_WORKFLOW], jobs[RELEASE_WORKFLOW]
    for side in _Side:
        _check_workflow_scope(side, by_file[side.value].doc, errors)
    _check_local_action_pins(repo, errors)

    ci_native, rel_native = ci[CI_RELEASE_NATIVE_JOB], rel[RELEASE_NATIVE_JOB]
    manual_native = manual[MANUAL_RELEASE_NATIVE_JOB]
    manual_bsd, rel_bsd = manual[MANUAL_RELEASE_FREEBSD_JOB], rel[RELEASE_FREEBSD_JOB]
    natives = (
        (_Side.CI, ci_native, CI_RELEASE_NATIVE_JOB),
        (_Side.MANUAL, manual_native, MANUAL_RELEASE_NATIVE_JOB),
        (_Side.RELEASE, rel_native, RELEASE_NATIVE_JOB),
    )
    for side, job, name, native in (
        *((side, job, name, True) for side, job, name in natives),
        (_Side.MANUAL, manual_bsd, MANUAL_RELEASE_FREEBSD_JOB, False),
        (_Side.RELEASE, rel_bsd, RELEASE_FREEBSD_JOB, False),
    ):
        where = f"{side.value} job {name!r}"
        _check_job_scope(
            job,
            where,
            _NATIVE_JOB_KEYS if native else _FREEBSD_JOB_KEYS,
            _NATIVE_RUNS_ON if native else _FREEBSD_RUNS_ON,
            errors,
        )
        if side is _Side.RELEASE:
            _check_tag_need(job, where, errors)
        _check_checkouts(job, where, repo, errors)
        _check_shells(job, where, repo, errors)
    for side, job, name in natives:
        _check_native_job(side, job, f"{side.value} job {name!r}", errors)
    _check_tail(rel_native, f"{RELEASE_WORKFLOW} job {RELEASE_NATIVE_JOB!r}", 4, None, repo, errors)
    rel_checkout = (_steps_of(rel_native) or [{}])[0].get("uses")
    for side, job, _name in natives[:2]:
        _compare("checkout action", (_steps_of(job) or [{}])[0].get("uses"), rel_checkout, errors, side.value)

    vm_uses = {}
    for side, job, name in ((_Side.MANUAL, manual_bsd, MANUAL_RELEASE_FREEBSD_JOB), (_Side.RELEASE, rel_bsd, RELEASE_FREEBSD_JOB)):
        vm_uses[side] = _check_freebsd_job(side, job, f"{side.value} job {name!r}", errors)
    if vm_uses[_Side.MANUAL] is not None and vm_uses[_Side.RELEASE] is not None:
        _compare("FreeBSD VM action", vm_uses[_Side.MANUAL], vm_uses[_Side.RELEASE], errors, MANUAL_RELEASE_WORKFLOW)
    rel_vm_run = next(iter(s.get("with", {}).get("run") for s in _steps_of(rel_bsd)[1:2] if isinstance(s.get("with"), dict)), None)
    vm_tail = "\n".join(_run_lines(rel_vm_run)[1:]) if isinstance(rel_vm_run, str) else None
    _check_tail(rel_bsd, f"{RELEASE_WORKFLOW} job {RELEASE_FREEBSD_JOB!r}", 3, vm_tail, repo, errors)
    _compare(
        "checkout action (FreeBSD)",
        (_steps_of(manual_bsd) or [{}])[0].get("uses"),
        (_steps_of(rel_bsd) or [{}])[0].get("uses"),
        errors,
        MANUAL_RELEASE_WORKFLOW,
    )

    ci_legs = _matrix_legs(ci_native, f"ci.yml job {CI_RELEASE_NATIVE_JOB!r}", _CI_LEG_KEYS, errors)
    manual_legs = _matrix_legs(
        manual_native, f"{MANUAL_RELEASE_WORKFLOW} job {MANUAL_RELEASE_NATIVE_JOB!r}", _CI_LEG_KEYS, errors
    )
    rel_legs = _matrix_legs(rel_native, f"{RELEASE_WORKFLOW} job {RELEASE_NATIVE_JOB!r}", _RELEASE_LEG_KEYS, errors)
    if ci_legs is None or manual_legs is None or rel_legs is None:
        return
    for target, leg in sorted(manual_legs.items()):
        if leg["os"].startswith(_LINUX_RUNNER_PREFIX):
            errors.append(
                f"check 23: {MANUAL_RELEASE_WORKFLOW} checks {target!r} on {leg['os']!r}, a Linux runner; every "
                f"Linux release target is checked in the merge queue by ci.yml's {CI_RELEASE_NATIVE_JOB}; refused"
            )
    for target in sorted(set(ci_legs).intersection(manual_legs)):
        errors.append(
            f"check 23: {target!r} is checked by both ci.yml's {CI_RELEASE_NATIVE_JOB} and "
            f"{MANUAL_RELEASE_WORKFLOW}'s {MANUAL_RELEASE_NATIVE_JOB}; each target has exactly one check; refused"
        )
    checked = {**manual_legs, **ci_legs}
    for target, leg in sorted(rel_legs.items()):
        if target not in checked:
            errors.append(
                f"check 23: {RELEASE_WORKFLOW} builds {target!r} but neither ci.yml's {CI_RELEASE_NATIVE_JOB} nor "
                f"{MANUAL_RELEASE_WORKFLOW}'s {MANUAL_RELEASE_NATIVE_JOB} checks it"
            )
        elif checked[target]["os"] != leg["os"]:
            checker = "ci.yml" if target in ci_legs else MANUAL_RELEASE_WORKFLOW
            errors.append(
                f"check 23: target {target!r} runs on {checked[target]['os']!r} in {checker} but "
                f"{leg['os']!r} in {RELEASE_WORKFLOW}; they must be equal"
            )
    for fname, legs in (("ci.yml", ci_legs), (MANUAL_RELEASE_WORKFLOW, manual_legs)):
        for target in sorted(set(legs) - set(rel_legs)):
            errors.append(f"check 23: {fname} checks {target!r}, which {RELEASE_WORKFLOW} does not build")

    published = {leg.get("artifact") for leg in rel_legs.values()}
    for step in _steps_of(rel_bsd):
        with_ = step.get("with")
        if uses_action(step.get("uses"), "actions/upload-artifact") and isinstance(with_, dict):
            published.add(with_.get("name"))
    expected_sets = [
        set(m.group(1).split())
        for step in _steps_of(rel[RELEASE_PUBLISH_JOB])
        for m in _RELEASE_EXPECTED.finditer(str(step.get("run", "")))
    ]
    expected = _only(expected_sets, f"{RELEASE_WORKFLOW} job {RELEASE_PUBLISH_JOB!r}", "`expected=\"..\"` list", errors)
    if isinstance(expected, set):
        for name in sorted(str(n) for n in published - expected):
            errors.append(f"check 23: {RELEASE_WORKFLOW} publishes {name!r} but its completeness gate does not expect it")
        for name in sorted(expected - published):
            errors.append(f"check 23: {RELEASE_WORKFLOW}'s completeness gate expects {name!r}, which no job publishes")


RUNTIME_PACKAGE = "ipe-runtime-rust"


def _joined_lines(text: str) -> list[str]:
    """The shell lines of a `run:` text, a trailing-backslash line joined
    to the next."""
    out: list[str] = []
    pending = ""
    for line in _run_lines(text):
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        out.append(pending + line)
        pending = ""
    if pending:
        out.append(pending)
    return out


_SHELL_PUNCTUATION = frozenset(";&|()")


def _shell_commands(line: str) -> list[list[str]] | None:
    """The word lists of the commands one shell line runs, split at `;`,
    `&&`, `||`, `|`, `&` and parentheses, or None when `shlex` cannot split it."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        words = list(lexer)
    except ValueError:
        return None
    commands: list[list[str]] = [[]]
    for word in words:
        if word and set(word) <= _SHELL_PUNCTUATION:
            commands.append([])
        else:
            commands[-1].append(word)
    return [command for command in commands if command]


def _clippy_flags(words: list[str]) -> list[str] | None:
    """The words a `cargo clippy` command passes cargo (those before `--`),
    or None when the command is not a `cargo clippy`."""
    for at, word in enumerate(words):
        if word != "cargo" and not word.endswith("/cargo"):
            continue
        rest = words[at + 1:]
        if rest and rest[0].startswith("+"):
            rest = rest[1:]
        if rest and rest[0] == "clippy":
            args = rest[1:]
            return args[: args.index("--")] if "--" in args else args
    return None


def _flag_values(flags: list[str], long: str, short: str | None) -> list[str]:
    """Every value `flags` gives `long` (`--x V`, `--x=V`) or `short` (`-s V`, `-sV`)."""
    values: list[str] = []
    i = 0
    while i < len(flags):
        word = flags[i]
        if word == long or word == short:
            if i + 1 < len(flags):
                values.append(flags[i + 1])
            i += 2
            continue
        if word.startswith(long + "="):
            values.append(word.removeprefix(long + "="))
        elif short is not None and word.startswith(short) and not word.startswith("--"):
            values.append(word.removeprefix(short))
        i += 1
    return values


def _clippy_reaches_runtime(flags: list[str]) -> bool:
    """Whether a `cargo clippy` with these cargo flags can lint the runtime:
    it names it, or names no package and does not exclude it."""
    packages = _flag_values(flags, "--package", "-p")
    if packages:
        return RUNTIME_PACKAGE in packages
    return RUNTIME_PACKAGE not in _flag_values(flags, "--exclude", None)


def _runtime_clippy_refusal(line: str, where: str) -> str | None:
    """Check 26's refusal of one shell line, or None."""
    commands = _shell_commands(line)
    if commands is None:
        if "clippy" not in line:
            return None
        return (
            f"check 26: {where}: `{line.strip()}` names `clippy` but cannot be "
            "split, so the targets it lints are unread"
        )
    for words in commands:
        flags = _clippy_flags(words)
        if flags is None or not _clippy_reaches_runtime(flags) or "--all-targets" in flags:
            continue
        targets = _flag_values(flags, "--target", None)
        if targets and all(target.startswith("wasm32-") for target in targets):
            continue
        return (
            f"check 26: {where}: `{line.strip()}` lints `{RUNTIME_PACKAGE}` without "
            "`--all-targets`, so its test code goes unlinted under that cfg set"
        )
    return None


def check_runtime_clippy_all_targets(wfs: WorkflowSet, entries: object, errors: list[str]) -> None:
    """Check 26: every host `cargo clippy` of the runtime lints every target."""
    for wf in wfs.workflows:
        for job in wf.jobs:
            steps = job.raw.get("steps")
            for n, step in enumerate(steps if isinstance(steps, list) else []):
                run = step.get("run") if isinstance(step, dict) else None
                if not isinstance(run, str):
                    continue
                for line in _joined_lines(run):
                    why = _runtime_clippy_refusal(line, f"{wf.fname} job `{job.job_id}` step {n}")
                    if why is not None:
                        errors.append(why)
    for entry in entries if isinstance(entries, list) else []:
        local = entry.get("local") if isinstance(entry, dict) else None
        runs = local.get("run") if isinstance(local, dict) else None
        for line in runs if isinstance(runs, list) else []:
            if not isinstance(line, str):
                continue
            for joined in _joined_lines(line):
                why = _runtime_clippy_refusal(joined, f"manifest `{entry.get('context')}` local.run")
                if why is not None:
                    errors.append(why)


# Check 27: the one local action that runs apt, and the front-end words no
# other `run:` may name (a path prefix allowed, `apt-cache`, `/etc/apt/` and
# `apt-mirrors.txt` not words of it).
APT_INSTALL_ACTION_FILE = "actions/apt-install/action.yml"
_APT_FRONTEND_RE = re.compile(r"(?<![\w.-])(?:apt-get|aptitude|apt)(?![\w./-])")


def _names_apt(text: str) -> bool:
    """`text` names an apt front end as a word, as written or quote-removed."""
    return any(_APT_FRONTEND_RE.search(t) for t in [text, *_quote_removed([text])])


def check_apt_one_path(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 27 (see the module docstring). Refuses, never skips, an action
    file it cannot read; a workflow the load refused is absent from `wfs`,
    its refusal on record."""
    root = wfs.root
    fix = f"install apt packages with `uses: {APT_INSTALL_ACTION}`"
    sources: list[tuple[str, list[tuple[str, object]]]] = [
        (os.path.join("workflows", wf.fname), [(f"job {wj.job_id!r}", wj.raw.get("steps")) for wj in wf.jobs])
        for wf in wfs.workflows
    ]
    for path in _local_action_files(root):
        name = os.path.relpath(path, root)
        if name == APT_INSTALL_ACTION_FILE:
            continue
        try:
            doc = _read_action(path)
        except (OSError, yaml.YAMLError) as e:
            errors.append(f"check 27: cannot read {path}: {e}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"check 27: {name} is not a mapping; refused")
            continue
        runs_ = doc.get("runs")
        sources.append((name, [("composite steps", runs_.get("steps"))] if isinstance(runs_, dict) else []))
    for name, groups in sources:
        for what, steps in groups:
            for n, st in enumerate(steps if isinstance(steps, list) else [], start=1):
                run = st.get("run") if isinstance(st, dict) else None
                if isinstance(run, str) and _names_apt(run):
                    errors.append(f"check 27: {name} {what} step {n} runs apt outside the one apt action; {fix}")


def read_manifest(path: str) -> object:
    """`check-manifest.yml` at `path`, parsed: the one manifest load. Raises
    `OSError`/`yaml.YAMLError` for the caller to refuse."""
    with open(path, encoding="utf-8") as f:
        return strict_yaml.safe_load(f)


def load_manifest() -> dict:
    doc = read_manifest(MANIFEST)
    if not isinstance(doc, dict) or "checks" not in doc:
        print("verify-manifest: manifest missing top-level `checks:`", file=sys.stderr)
        sys.exit(2)
    return doc


# Check 28: the `deny.toml [graph]` feature every graph must carry besides the
# release features (the runtime's shipped surface), and the `[graph]` keys
# that would narrow the judged graph.
DENY_GRAPH_BASE_FEATURE = "full"
_DENY_GRAPH_NARROWING_KEYS = ("targets", "exclude")
# The keys deny.toml may hold. cargo-deny still reads a top-level `targets`,
# `exclude` or `features` as graph scope, and `[graph].exclude-unpublished`
# drops roots, so every key outside these sets is refused, never read past.
_DENY_TOP_LEVEL_KEYS = frozenset({"graph", "advisories", "licenses", "bans", "sources", "output"})
_DENY_GRAPH_KEYS = frozenset({"all-features", "no-default-features", "features", "exclude-dev"})


def check_deny_graph_covers_release(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 28 (see the module docstring)."""
    doc = _load_toml(os.path.join(os.path.dirname(root), "deny.toml"))
    if isinstance(doc, str):
        errors.append(f"check 28: deny.toml {doc}; refused")
        return
    for key in sorted(set(doc) - _DENY_TOP_LEVEL_KEYS):
        errors.append(
            f"check 28: deny.toml top-level `{key}` is outside {sorted(_DENY_TOP_LEVEL_KEYS)}; cargo-deny "
            "reads a top-level `targets`, `exclude` or `features` as the judged graph's scope; refused"
        )
    graph = doc.get("graph")
    if not isinstance(graph, dict):
        errors.append("check 28: deny.toml has no `[graph]` table, so the scan judges the default features only; refused")
        return
    for key in sorted(set(graph) - _DENY_GRAPH_KEYS - set(_DENY_GRAPH_NARROWING_KEYS)):
        errors.append(f"check 28: deny.toml `[graph].{key}` is outside {sorted(_DENY_GRAPH_KEYS)}; refused")
    features = graph.get("features")
    if not isinstance(features, list) or not all(isinstance(f, str) for f in features):
        errors.append(f"check 28: deny.toml `[graph].features` must be a list of strings, not {features!r}; refused")
        return
    for want in (DENY_GRAPH_BASE_FEATURE, *release_build.release_features()):
        if want not in features:
            errors.append(
                f"check 28: deny.toml `[graph].features` lacks {want!r}, so crates the release build links "
                f"(`--features {release_build.RELEASE_FEATURE}`) are never judged; refused"
            )
    for key in ("all-features", "no-default-features"):
        if graph.get(key) is not False:
            errors.append(
                f"check 28: deny.toml `[graph].{key}` must be `false`, not {graph.get(key)!r} — the feature "
                "list is the scanned set, stated explicitly; refused"
            )
    for key in _DENY_GRAPH_NARROWING_KEYS:
        if key in graph:
            errors.append(f"check 28: deny.toml `[graph].{key}` narrows the judged graph; refused")


# Check 30: cargo's feature-name grammar, a bare name with no dependency part.
_BARE_FEATURE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+.-]*")


def _member_manifests(repo: str, errors: list[str]) -> dict[str, dict] | None:
    """Each workspace member's parsed manifest by package name, or None (refused)."""
    ws = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(ws, str):
        errors.append(f"check 30: the workspace Cargo.toml {ws}; refused")
        return None
    workspace = ws.get("workspace")
    members = workspace.get("members") if isinstance(workspace, dict) else None
    if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
        errors.append("check 30: the workspace Cargo.toml has no list of `[workspace].members`; refused")
        return None
    out: dict[str, dict] = {}
    for member in members:
        if any(c in member for c in "*?["):
            errors.append(f"check 30: workspace member {member!r} is a glob, which this check does not expand; refused")
            return None
        doc = _load_toml(os.path.join(repo, member, "Cargo.toml"))
        if isinstance(doc, str):
            errors.append(f"check 30: {member}/Cargo.toml {doc}; refused")
            return None
        package = doc.get("package")
        name = package.get("name") if isinstance(package, dict) else None
        if isinstance(name, str):
            out[name] = doc
    return out


def check_release_feature_live(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 30 (see the module docstring)."""
    manifests = _member_manifests(os.path.dirname(root), errors)
    if manifests is None:
        return
    declared: dict[str, set[str]] = {}
    for pkg in release_build.RELEASE_PACKAGES:
        doc = manifests.get(pkg)
        if doc is None:
            errors.append(f"check 30: release package {pkg!r} is no workspace member; refused")
            return
        features = doc.get("features")
        declared[pkg] = set(features) if isinstance(features, dict) else set()
    features = release_build.release_features()
    if not features:
        errors.append("check 30: `release_build.RELEASE_FEATURE` names no feature; refused")
    for feature in features:
        if not _BARE_FEATURE_RE.fullmatch(feature):
            errors.append(
                f"check 30: release feature {feature!r} is not a bare feature name; cargo binds "
                f"`<pkg>/<feature>` to a dependency keyed `<pkg>` (a dev edge the release graph "
                f"lacks) when there is one, so spell it bare; refused"
            )
            continue
        owners = [pkg for pkg in release_build.RELEASE_PACKAGES if feature in declared[pkg]]
        if len(owners) != 1:
            errors.append(
                f"check 30: release feature {feature!r} is declared by {owners or 'no release package'}, "
                f"not exactly one of {list(release_build.RELEASE_PACKAGES)}; refused"
            )


# Check 29: the one advisory id grammar both ignore lists hold.
_RUSTSEC_ID_RE = re.compile(r"RUSTSEC-[0-9]{4}-[0-9]{4}")


def _advisory_ignores(doc: dict[str, object], name: str, errors: list[str]) -> set[str] | None:
    """The `RUSTSEC-` ids of `doc`'s `[advisories].ignore`, or None (with each
    refusal appended) when an entry is not one."""
    adv = doc.get("advisories")
    ignore = adv.get("ignore", []) if isinstance(adv, dict) else None
    if not isinstance(ignore, list):
        errors.append(f"check 29: {name} `[advisories].ignore` must be a list, not {ignore!r}; refused")
        return None
    ids: set[str] = set()
    ok = True
    for entry in ignore:
        rid = entry.get("id") if isinstance(entry, dict) else entry
        if not isinstance(rid, str) or not _RUSTSEC_ID_RE.fullmatch(rid):
            errors.append(f"check 29: {name} `[advisories].ignore` entry {entry!r} is not a RUSTSEC id; refused")
            ok = False
            continue
        ids.add(rid)
    return ids if ok else None


# Check 29: the advisory ids cargo-audit alone ignores, each with the package
# it names. cargo-audit reads every package the lockfile records; cargo-deny
# reads the activated graph, so an advisory against an optional dependency no
# crate activates is met by the first and never by the second.
AUDIT_LOCKFILE_ONLY_IGNORES: dict[str, str] = {
    # rkyv: rust_decimal's optional archive backend, recorded in every lockfile
    # that holds rust_decimal and activated by none.
    "RUSTSEC-2026-0235": "rkyv",
}


def _lockfile_packages(repo: str, errors: list[str]) -> set[str] | None:
    """The package names of `repo`'s root `Cargo.lock`, or None (refused)."""
    doc = _load_toml(os.path.join(repo, "Cargo.lock"))
    if isinstance(doc, str):
        errors.append(f"check 29: Cargo.lock {doc}; refused")
        return None
    packages = doc.get("package")
    if not isinstance(packages, list):
        errors.append("check 29: Cargo.lock has no `[[package]]` list; refused")
        return None
    return {p["name"] for p in packages if isinstance(p, dict) and isinstance(p.get("name"), str)}


def check_audit_ignores_equal(
    errors: list[str],
    root: str = REPO_ROOT,
    lockfile_only: dict[str, str] | None = None,
) -> None:
    """Check 29 (see the module docstring)."""
    only = AUDIT_LOCKFILE_ONLY_IGNORES if lockfile_only is None else lockfile_only
    repo = os.path.dirname(root)
    sides: list[set[str]] = []
    for name in ("deny.toml", ".cargo/audit.toml"):
        doc = _load_toml(os.path.join(repo, name))
        if isinstance(doc, str):
            errors.append(f"check 29: {name} {doc}; refused")
            return
        ids = _advisory_ignores(doc, name, errors)
        if ids is None:
            return
        sides.append(ids)
    deny, audit = sides
    for rid in sorted(only):
        if not _RUSTSEC_ID_RE.fullmatch(rid):
            errors.append(f"check 29: lockfile-only id {rid!r} is not a RUSTSEC id; refused")
    both = deny.intersection(only)
    if both:
        errors.append(
            f"check 29: deny.toml ignores {sorted(both)}, which AUDIT_LOCKFILE_ONLY_IGNORES names as "
            "met only in the lockfile; an id is cargo-deny's or lockfile-only, never both; refused"
        )
    want = deny.union(only)
    if want - audit:
        errors.append(
            f"check 29: .cargo/audit.toml does not ignore {sorted(want - audit)}, which deny.toml or "
            "AUDIT_LOCKFILE_ONLY_IGNORES accepts; the ignore lists must be one set; refused"
        )
    if audit - want:
        errors.append(
            f"check 29: .cargo/audit.toml ignores {sorted(audit - want)} that neither deny.toml nor "
            "AUDIT_LOCKFILE_ONLY_IGNORES accepts; the ignore lists must be one set; refused"
        )
    if not only:
        return
    packages = _lockfile_packages(repo, errors)
    if packages is None:
        return
    for rid, package in sorted(only.items()):
        if package not in packages:
            errors.append(
                f"check 29: lockfile-only {rid} names `{package}`, which Cargo.lock no longer "
                "records; the exemption is stale, so drop it from .cargo/audit.toml and "
                "AUDIT_LOCKFILE_ONLY_IGNORES; refused"
            )


# Check 31: the cargo-deny diagnostic codes a stale exemption raises — an
# advisory or yanked ignore, a bans skip, skip-tree, wrapper, bypass, glob or
# replacement ignore, a license allowance or exception, a source or org
# allowance the judged graph never meets. cargo-deny warns on each by default.
DENY_STALE_EXEMPTION_CODES = (
    "advisory-not-detected",
    "yanked-not-detected",
    "unknown-advisory",
    "unmatched-skip",
    "unnecessary-skip",
    "unused-wrapper",
    "unmatched-wrapper",
    "unmatched-skip-root",
    "unmatched-bypass",
    "unmatched-path-bypass",
    "unmatched-glob",
    "unmatched-replacement-ignore",
    "license-not-encountered",
    "license-exception-not-encountered",
    "unmatched-source",
    "unmatched-organization",
)
# The lint re-levelling options; a short one also takes its value glued on.
_DENY_RELEVEL_LONG = ("--allow", "--warn")
_DENY_RELEVEL_SHORT = ("-A", "-W")


def _deny_check_args(words: list[str]) -> list[str] | None:
    """The words after `check` when `words` runs `cargo deny check`, else None.

    Read wherever the command sits in `words` — behind an env assignment,
    `env`, `timeout` or another wrapper — and through a `+toolchain` or cargo
    global options before `deny`: any `deny` word after a `cargo` word, or any
    `cargo-deny` word, followed by `check`. A non-deny line that matches is
    refused, never a deny line that slips past."""
    for at, word in enumerate(words):
        rest: list[str] | None = None
        if posixpath.basename(word) == "cargo-deny":
            rest = words[at + 1 :]
        elif posixpath.basename(word) == "cargo" and "deny" in words[at + 1 :]:
            after = words[at + 1 :]
            rest = after[after.index("deny") + 1 :]
        if rest is not None and "check" in rest:
            return rest[rest.index("check") + 1 :]
    return None


def _is_relevel(word: str) -> bool:
    """`word` re-levels a cargo-deny lint (`-A`/`-W`, `--allow`/`--warn`)."""
    return any(word == f or word.startswith(f + "=") for f in _DENY_RELEVEL_LONG) or any(
        word.startswith(f) for f in _DENY_RELEVEL_SHORT
    )


def _denied_codes(args: list[str]) -> tuple[set[str], list[str]]:
    """The codes `args` denies, and the re-levelling words it holds."""
    denied: set[str] = set()
    relevel: list[str] = []
    it = iter(args)
    for word in it:
        if word in ("-D", "--deny"):
            denied.add(next(it, ""))
        elif word.startswith("--deny="):
            denied.add(word[len("--deny=") :])
        elif word.startswith("-D"):
            denied.add(word[2:])
        elif _is_relevel(word):
            relevel.append(word)
    return denied, relevel


def _deny_stale_refusal(line: str, where: str) -> str | None:
    """Check 31's refusal of one shell line, or None."""
    commands = _shell_commands(line)
    if commands is None:
        if "cargo deny" not in line and "cargo-deny" not in line:
            return None
        return (
            f"check 31: {where}: `{line.strip()}` names cargo-deny but cannot be split, "
            "so its lint levels are unread; refused"
        )
    for words in commands:
        args = _deny_check_args(words)
        if args is None:
            continue
        denied, relevel = _denied_codes(args)
        if relevel:
            return (
                f"check 31: {where}: `{line.strip()}` re-levels cargo-deny lints with {relevel}, "
                "so a stale exemption may pass; refused"
            )
        missing = [c for c in DENY_STALE_EXEMPTION_CODES if c not in denied]
        if missing:
            return (
                f"check 31: {where}: `{line.strip()}` does not deny {missing}, so an exemption the "
                "judged graph never meets passes as a warning; refused"
            )
    return None


def _runs_deny_check(line: str) -> bool:
    """`line` runs `cargo deny check` (an unsplittable line never counts)."""
    commands = _shell_commands(line)
    return commands is not None and any(_deny_check_args(w) is not None for w in commands)


def check_deny_refuses_stale_exemptions(wfs: WorkflowSet, entries: object, errors: list[str]) -> None:
    """Check 31 (see the module docstring)."""
    runs = 0
    for wf in wfs.workflows:
        for job in wf.jobs:
            steps = job.raw.get("steps")
            for n, step in enumerate(steps if isinstance(steps, list) else []):
                run = step.get("run") if isinstance(step, dict) else None
                if not isinstance(run, str):
                    continue
                for line in _joined_lines(run):
                    runs += _runs_deny_check(line)
                    why = _deny_stale_refusal(line, f"{wf.fname} job `{job.job_id}` step {n}")
                    if why is not None:
                        errors.append(why)
    if runs == 0:
        errors.append("check 31: no workflow runs `cargo deny check`, so no stale exemption is ever refused; refused")
    for entry in entries if isinstance(entries, list) else []:
        local = entry.get("local") if isinstance(entry, dict) else None
        lines = local.get("run") if isinstance(local, dict) else None
        for line in lines if isinstance(lines, list) else []:
            text = line.get("cmd") if isinstance(line, dict) else line
            if not isinstance(text, str):
                continue
            for joined in _joined_lines(text):
                why = _deny_stale_refusal(joined, f"manifest `{entry.get('context')}` local.run")
                if why is not None:
                    errors.append(why)



# Check 32: the one lockfile the pinned dependency set lives in, and the
# `cargo audit` options a gating audit step may carry: a `--file` naming it
# (optional, the default) and the `--deny warnings` it must carry, so an
# unsound, unmaintained or yanked package fails the gate like a vulnerability.
PINNED_SET_LOCK = "Cargo.lock"
AUDIT_DENY_LEVEL = "warnings"
_AUDIT_OPTIONS = {"--file": "file", "-f": "file", "--deny": "deny", "-D": "deny"}
# The only `.cargo/audit.toml` content: `[advisories].ignore`. Every other
# key (`severity_threshold`, `informational_warnings`, `[database]`,
# `[output]`, `[yanked]`, ...) re-levels or narrows what the gating audit
# reports.
_AUDIT_CONFIG_KEYS = {"advisories": frozenset({"ignore"})}
# Third-party actions that judge supply chain without a `run:` line.
_SUPPLY_CHAIN_JUDGE_ACTIONS = frozenset({
    "rustsec/audit-check",
    "actions-rs/audit-check",
    "embarkstudios/cargo-deny-action",
})


def _gating_audit_options(args: list[str]) -> dict[str, str] | None:
    """`args` (the words after `cargo audit`) read as options, or None when a
    word is no `_AUDIT_OPTIONS` option, lacks its value, or repeats one."""
    seen: dict[str, str] = {}
    at = 0
    while at < len(args):
        word = args[at]
        name, eq, value = word.partition("=")
        if not eq:
            name = word
            if at + 1 >= len(args):
                return None
            value = args[at + 1]
            at += 1
        at += 1
        key = _AUDIT_OPTIONS.get(name)
        if key is None or key in seen or (eq and name.startswith("-") and not name.startswith("--")):
            return None
        seen[key] = value
    return seen


# The keys a gating audit step may carry: no `if:`, `continue-on-error:`,
# `env:`, `shell:` or `working-directory:`, so it runs whenever its job does,
# at the repository root, as the one command its `run:` names.
_AUDIT_STEP_KEYS = frozenset({"name", "id", "run", "timeout-minutes"})


def _audit_args(words: list[str]) -> list[str] | None:
    """The words after `audit` when `words` runs cargo-audit, else None.

    Read wherever the command sits in `words`: any `audit` word after a
    `cargo` word, or any `cargo-audit` word (its own `audit` word skipped)."""
    for at, word in enumerate(words):
        base = posixpath.basename(word)
        if base == "cargo-audit":
            rest = words[at + 1 :]
            return rest[1:] if rest[:1] == ["audit"] else rest
        if base == "cargo" and "audit" in words[at + 1 :]:
            after = words[at + 1 :]
            return after[after.index("audit") + 1 :]
    return None


def _is_audit_ignore(word: str) -> bool:
    """`word` passes cargo-audit an advisory to ignore on the command line."""
    return word == "--ignore" or word.startswith("--ignore=")


def _working_directory(node: object) -> object:
    """A job's or workflow's `defaults.run.working-directory`, or None."""
    defaults = node.get("defaults") if isinstance(node, dict) else None
    run = defaults.get("run") if isinstance(defaults, dict) else None
    return run.get("working-directory") if isinstance(run, dict) else None


def _judges_supply_chain(words: list[str]) -> bool:
    """`words` runs `cargo audit` or `cargo deny ... check`."""
    if _audit_args(words) is not None:
        return True
    for at, word in enumerate(words):
        base = posixpath.basename(word)
        rest = words[at + 1 :]
        if base == "cargo-deny" or (base == "cargo" and "deny" in rest):
            return "check" in rest
    return False


def _gating_audit_refusal(wf: Workflow, job: WorkflowJob, step: dict) -> str | None:
    """Why `step` (a step of a `gate` producer job that runs cargo-audit) does
    not judge the whole pinned set on every run, or None when it does."""
    extra = sorted(set(step) - _AUDIT_STEP_KEYS)
    if extra:
        return f"the step carries {extra}, which may skip it, mask its failure or move it off the root"
    if not _always_runs(job.raw):
        return "the job carries `continue-on-error:` or a literal-false `if:`, which reports a failure as passing"
    if "if" in job.raw:
        return "the job carries an `if:`, so it can be skipped, and a skipped required check reads as passing"
    for scope, node in (("job", job.raw), ("workflow", wf.doc)):
        if _working_directory(node) is not None:
            return f"the {scope} sets `defaults.run.working-directory`, so the audit does not run at the root"
    run = step.get("run")
    lines = _joined_lines(run) if isinstance(run, str) else []
    if len(lines) != 1:
        return "the `run:` holds more than one shell line, so the audit's exit status may not be the step's"
    commands = _shell_commands(lines[0])
    if commands is None or len(commands) != 1:
        return f"`{lines[0].strip()}` is not one command, so the audit's exit status may not be the step's"
    words = commands[0]
    options = _gating_audit_options(words[2:]) if words[:2] == ["cargo", "audit"] else None
    if (
        options is None
        or options.get("deny") != AUDIT_DENY_LEVEL
        or options.get("file", PINNED_SET_LOCK) != PINNED_SET_LOCK
    ):
        return (
            f"`{lines[0].strip()}` is not `cargo audit --deny {AUDIT_DENY_LEVEL}` with at most "
            f"`--file {PINNED_SET_LOCK}`, so it may judge another lockfile, pass an unsound, "
            "unmaintained or yanked package, ignore an advisory outside `.cargo/audit.toml`, or skip "
            "the advisory fetch"
        )
    return None


def _step_scripts(step: object) -> list[str]:
    """The shell texts `step` runs: its `run:`, and the `with.run` script an
    action such as a VM runner executes."""
    if not isinstance(step, dict):
        return []
    with_ = step.get("with")
    texts = [step.get("run"), with_.get("run") if isinstance(with_, dict) else None]
    return [t for t in texts if isinstance(t, str)]


def _line_commands(line: str) -> list[list[str]]:
    """The commands of one shell line; a line `shlex` cannot split is read
    as one whitespace-split command, so a judge on it is still seen."""
    commands = _shell_commands(line)
    return [line.split()] if commands is None else commands


def _uses_judge_action(step: object) -> bool:
    """`step` runs a third-party supply-chain judge action."""
    uses = step.get("uses") if isinstance(step, dict) else None
    return isinstance(uses, str) and uses.split("@", 1)[0].lower() in _SUPPLY_CHAIN_JUDGE_ACTIONS


def _audit_config_refusals(repo: str) -> list[str]:
    """Why `.cargo/audit.toml` re-levels the audit (each key outside
    `[advisories].ignore`), empty when it only ignores."""
    doc = _load_toml(os.path.join(repo, ".cargo", "audit.toml"))
    if isinstance(doc, str):
        return [f".cargo/audit.toml {doc}"]
    out: list[str] = []
    for key, value in sorted(doc.items()):
        allowed = _AUDIT_CONFIG_KEYS.get(key)
        if allowed is None or not isinstance(value, dict):
            out.append(f".cargo/audit.toml holds `{key}`")
            continue
        out.extend(f".cargo/audit.toml holds `{key}.{sub}`" for sub in sorted(set(value) - allowed))
    return out


def check_pinned_set_audited(
    wfs: WorkflowSet, typed_entries: list[ManifestEntry], errors: list[str], root: str = REPO_ROOT
) -> None:
    """Check 32 (see the module docstring)."""
    for why in _audit_config_refusals(os.path.dirname(root)):
        errors.append(
            f"check 32: {why}; only `[advisories].ignore` may live there, since any other key "
            "re-levels, narrows or un-fetches what the gating audit reports; refused"
        )
    gates = {e.context for e in typed_entries if e.disposition == "gate"}
    gating = 0
    refusals: list[str] = []
    for wf in wfs.workflows:
        for job in wf.jobs:
            is_gate = any(ctx in gates for ctx in job.contexts)
            steps = job.raw.get("steps")
            for n, step in enumerate(steps if isinstance(steps, list) else []):
                where = f"{wf.fname} job `{job.job_id}` step {n}"
                audits = False
                for line in (ln for text in _step_scripts(step) for ln in _joined_lines(text)):
                    for words in _line_commands(line):
                        args = _audit_args(words)
                        if args is None:
                            continue
                        audits = True
                        if any(_is_audit_ignore(w) for w in args):
                            errors.append(
                                f"check 32: {where}: `{line.strip()}` ignores an advisory on the command "
                                "line; an advisory is ignored only through `.cargo/audit.toml` (check 29); "
                                "refused"
                            )
                if not (audits and is_gate):
                    continue
                why = _gating_audit_refusal(wf, job, step)
                if why is None:
                    gating += 1
                else:
                    refusals.append(f"{where}: {why}")
    if gating == 0:
        detail = "; ".join(refusals) if refusals else "no `gate` producer job runs `cargo audit`"
        errors.append(
            f"check 32: no `gate` context's producer job audits the pinned set `{PINNED_SET_LOCK}` "
            f"lockfile-wide as an unconditional root step ({detail}); every emitted lock is seeded "
            "from it, so its advisories would ship unjudged; refused"
        )
    by_context = {e.context: e for e in typed_entries}
    for wf in wfs.workflows:
        for job in wf.jobs:
            steps = job.raw.get("steps")
            judges = any(
                _uses_judge_action(step)
                or any(
                    _judges_supply_chain(words)
                    for text in _step_scripts(step)
                    for line in _joined_lines(text)
                    for words in _line_commands(line)
                )
                for step in (steps if isinstance(steps, list) else [])
            )
            if not judges:
                continue
            for ctx in job.contexts:
                entry = by_context.get(ctx)
                if entry is not None and entry.disposition == "informational":
                    errors.append(
                        f"check 32: {ctx!r} ({wf.fname} job `{job.job_id}`) runs a supply-chain judge "
                        "(`cargo audit` / `cargo deny check`) but is `informational`, so its red reaches "
                        "no merge decision and no nightly verdict; classify it `gate` or `nightly-gate` "
                        "with `guards: Security`; refused"
                    )
    for entry in typed_entries:
        if not entry.internal:
            continue
        wf = next((w for w in wfs.workflows if w.fname == entry.producer), None)
        job_ids = {j.job_id for j in wf.jobs if entry.context in j.contexts} if wf is not None else set()
        covered = any(
            other is not entry
            and not other.internal
            and other.producer == entry.producer
            and job_ids.intersection(other.aggregates)
            for other in typed_entries
        )
        if not covered:
            errors.append(
                f"check 32: {entry.context!r} is `internal: true` but no aggregator of "
                f"{entry.producer!r} names its job in `aggregates:`, so its result reaches no "
                "surface at all; refused"
            )


# Check 33: the runtime manifest whose features name every dependency an
# emitted program can link, the license set deny.toml may allow outright, and
# the per-crate exceptions it may grant (crate -> licenses), each a maintainer
# decision. A new allowance edits deny.toml and this table together.
RUNTIME_MANIFEST = "src/runtime/rust/Cargo.toml"
DENY_LICENSE_ALLOW = frozenset({
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
})
DENY_LICENSE_EXCEPTIONS: dict[str, frozenset[str]] = {
    "cssparser": frozenset({"MPL-2.0"}),
    "cssparser-macros": frozenset({"MPL-2.0"}),
    "dtoa-short": frozenset({"MPL-2.0"}),
    "option-ext": frozenset({"MPL-2.0"}),
    "selectors": frozenset({"MPL-2.0"}),
}
# The `[advisories]` scopes deny.toml must widen to the whole graph (the
# default reports only workspace members' direct dependencies), and the
# `[advisories]` / `[licenses]` keys it may hold at all.
DENY_ADVISORY_SCOPES = {"unsound": "all", "unmaintained": "all"}
_DENY_ADVISORY_KEYS = frozenset({"ignore", *DENY_ADVISORY_SCOPES})
_DENY_LICENSE_KEYS = frozenset({"allow", "exceptions", "confidence-threshold", "private"})
_DENY_EXCEPTION_KEYS = frozenset({"crate", "allow"})


def _feature_edges(features: dict[str, object], optional: set[str], roots: list[str]) -> set[str] | None:
    """The dependency edges `roots` turn on through `features`: each `dep:x`
    or optional dependency as `x`, each `x/f` or `x?/f` as `x` and `x/f`.
    None when a feature value is not a list of strings."""
    seen: set[str] = set()
    edges: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in features:
            if name in optional:
                edges.add(name)
            continue
        value = features[name]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return None
        for item in value:
            if item.startswith("dep:"):
                edges.add(item[4:])
            elif "/" in item:
                dep, sub = item.split("/", 1)
                dep = dep.removesuffix("?")
                edges.update((dep, f"{dep}/{sub}"))
            else:
                stack.append(item)
    return edges


def _optional_deps(doc: dict[str, object]) -> set[str]:
    """The names of `doc`'s optional dependencies, target tables included."""
    tables = [doc.get("dependencies")]
    targets = doc.get("target")
    if isinstance(targets, dict):
        tables += [t.get("dependencies") for t in targets.values() if isinstance(t, dict)]
    return {
        name
        for table in tables
        if isinstance(table, dict)
        for name, spec in table.items()
        if isinstance(spec, dict) and spec.get("optional") is True
    }


def check_deny_judges_emittable(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 33 (see the module docstring)."""
    repo = os.path.dirname(root)
    deny = _load_toml(os.path.join(repo, "deny.toml"))
    runtime = _load_toml(os.path.join(repo, RUNTIME_MANIFEST))
    for name, doc in (("deny.toml", deny), (RUNTIME_MANIFEST, runtime)):
        if isinstance(doc, str):
            errors.append(f"check 33: {name} {doc}; refused")
    if isinstance(deny, str) or isinstance(runtime, str):
        return
    graph = deny.get("graph")
    judged = graph.get("features") if isinstance(graph, dict) else None
    features = runtime.get("features")
    if not isinstance(judged, list) or not all(isinstance(f, str) for f in judged) or not isinstance(features, dict):
        errors.append(f"check 33: deny.toml `[graph].features` or {RUNTIME_MANIFEST} `[features]` is unreadable; refused")
        return
    optional = _optional_deps(runtime)
    covered = _feature_edges(features, optional, list(judged))
    reach = {feature: _feature_edges(features, optional, [feature]) for feature in features}
    if covered is None or any(edges is None for edges in reach.values()):
        errors.append(f"check 33: {RUNTIME_MANIFEST} `[features]` holds a value that is not a list of names; refused")
        return
    for feature, edges in sorted(reach.items()):
        missing = sorted((edges or set()) - covered)
        if missing:
            errors.append(
                f"check 33: runtime feature {feature!r} turns on {missing}, which the deny.toml graph "
                f"({judged}) never reaches, so an emitted program that selects it links crates whose "
                f"licenses, bans and sources no gate judges; add {feature!r} to `[graph].features`; refused"
            )
    advisories = deny.get("advisories")
    advisories = advisories if isinstance(advisories, dict) else {}
    for key in sorted(set(advisories) - _DENY_ADVISORY_KEYS):
        errors.append(f"check 33: deny.toml `[advisories].{key}` is outside {sorted(_DENY_ADVISORY_KEYS)}; refused")
    for key, want in DENY_ADVISORY_SCOPES.items():
        if advisories.get(key) != want:
            errors.append(
                f"check 33: deny.toml `[advisories].{key}` is {advisories.get(key)!r}, not {want!r}, so a "
                f"dependency's {key} advisory goes unreported; refused"
            )
    licenses = deny.get("licenses")
    licenses = licenses if isinstance(licenses, dict) else {}
    for key in sorted(set(licenses) - _DENY_LICENSE_KEYS):
        errors.append(f"check 33: deny.toml `[licenses].{key}` is outside {sorted(_DENY_LICENSE_KEYS)}; refused")
    allow = licenses.get("allow")
    allowed = set(allow) if isinstance(allow, list) and all(isinstance(a, str) for a in allow) else None
    if allowed != DENY_LICENSE_ALLOW:
        extra = sorted(allowed - DENY_LICENSE_ALLOW) if allowed is not None else allow
        errors.append(
            f"check 33: deny.toml `[licenses].allow` is not `DENY_LICENSE_ALLOW` (extra {extra}, missing "
            f"{sorted(DENY_LICENSE_ALLOW - (allowed or set()))}); a license allowed outright covers every "
            "crate, so it is a maintainer decision recorded in both places; refused"
        )
    exceptions = licenses.get("exceptions", [])
    granted: dict[str, frozenset[str]] = {}
    for entry in exceptions if isinstance(exceptions, list) else [exceptions]:
        crate = entry.get("crate") if isinstance(entry, dict) else None
        licenses_ = entry.get("allow") if isinstance(entry, dict) else None
        if (
            not isinstance(entry, dict)
            or set(entry) != _DENY_EXCEPTION_KEYS
            or not isinstance(crate, str)
            or not isinstance(licenses_, list)
            or not all(isinstance(x, str) for x in licenses_)
            or crate in granted
        ):
            errors.append(
                f"check 33: deny.toml license exception {entry!r} is not one `{{ crate, allow }}` entry "
                "per crate; refused"
            )
            continue
        granted[crate] = frozenset(licenses_)
    if granted != DENY_LICENSE_EXCEPTIONS:
        diff = sorted(set(granted.items()) ^ set(DENY_LICENSE_EXCEPTIONS.items()))
        errors.append(
            f"check 33: deny.toml `[[licenses.exceptions]]` differ from `DENY_LICENSE_EXCEPTIONS` at "
            f"{[(c, sorted(l)) for c, l in diff]}; a per-crate license allowance is a maintainer decision "
            "recorded in both places; refused"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.parse_args()

    manifest = load_manifest()
    entries = manifest["checks"]
    by_context: dict[str, dict] = {}
    errors: list[str] = []

    # ---- 2. manifest self-consistency ----
    for e in entries:
        ctx = e.get("context")
        disp = e.get("disposition")
        if not ctx:
            errors.append(f"manifest entry without a context: {e!r}")
            continue
        if ctx in by_context:
            errors.append(f"duplicate manifest context: {ctx!r}")
        by_context[ctx] = e
        if disp not in VALID_DISPOSITIONS:
            errors.append(f"{ctx!r}: invalid disposition {disp!r} (want one of {sorted(VALID_DISPOSITIONS)})")
            continue
        if disp == "informational" and not e.get("owner"):
            errors.append(f"{ctx!r}: informational check must name an `owner`")
        if disp == "informational" and e.get("guards"):
            errors.append(
                f"{ctx!r}: guards {e['guards']!r} but is informational — a "
                "Security/Soundness/SEAL guarantee may not be un-gated"
            )
        if disp in ("gate", "nightly-gate") and not e.get("producer"):
            errors.append(f"{ctx!r}: {disp} entry has no producer workflow")
        if disp == "gate-external" and e.get("producer"):
            errors.append(
                f"{ctx!r}: disposition=gate-external must have no producer — the "
                "status is posted out-of-band, not by a CI workflow"
            )
        if disp == "delete" and e.get("producer"):
            errors.append(
                f"{ctx!r}: disposition=delete but a producer is set — a live "
                "check may not be marked delete"
            )

    # ---- 0. one typed load of every workflow; its refusals are errors ----
    workflows = WorkflowSet.load(REPO_ROOT)
    errors.extend(workflows.rendered())
    check_permissions(workflows, errors)

    # ---- 1. every produced context is classified ----
    jobs = workflows.jobs()
    produced = produced_contexts(jobs)
    manifest_ctxs = set(by_context)

    # ---- 1b. manifest references name real workflows, contexts and jobs;
    # context names are unique over every workflow ----
    typed_entries = check_manifest_references(workflows, entries, errors)
    check_context_stems(workflows, errors)
    check_env_contexts(workflows, errors)

    # ---- 1c. every required job's guards are closed and it holds a decider;
    # 1d. every tool a step runs is a listed invocation ----
    check_required_guards(workflows, typed_entries, entries, errors)
    check_tool_invocations(workflows, errors)

    # A job some entry's `aggregates:` names (by job id, in that entry's
    # producer) is a matrix leg / prep job whose result rolls up into that
    # single promotable context; its contexts inherit the aggregator's
    # disposition and are classified.
    aggregated: set[tuple[str, str]] = {
        (e.producer, a) for e in typed_entries if e.producer is not None for a in e.aggregates
    }
    aggregated_ctxs = {
        ctx for job in jobs if (job.workflow, job.job_id) in aggregated for ctx in job.contexts
    }

    for ctx, producers in sorted(produced.items()):
        if ctx in manifest_ctxs or ctx in aggregated_ctxs:
            continue
        errors.append(
            f"produced context {ctx!r} (from {producers[0]}) has NO disposition in "
            "ci/check-manifest.yml — every check must be classified"
        )

    # ---- 5. ci/deterministic-checks.json vs the watcher + ci.yml steps ----
    check_deterministic_set(workflows, errors)
    check_test_watchers(workflows, errors)

    # ---- 6+7. rustc wiring + cache saves; pinned CI inputs + env-file writes ----
    local_actions = check_workflow_steps(workflows, errors)

    # ---- 8. merge queue: gate producers trigger on it; its runs stay secret-free ----
    check_merge_queue(
        workflows,
        {
            wf.fname
            for ctx, e in by_context.items()
            if e.get("disposition") == "gate"
            for wf, _ in _producing_jobs(workflows).get(ctx, [])
        },
        errors,
    )

    # ---- 9. no release-only skip-as-pass on a gate producer ----
    check_release_only_skips(
        workflows,
        {ctx for ctx, e in by_context.items() if e.get("disposition") == "gate"},
        errors,
    )

    # ---- 10. fast gate first: heavy test shards need every fast gate ----
    check_fast_gate_first(
        workflows,
        {ctx for ctx, e in by_context.items() if e.get("disposition") == "gate"},
        errors,
    )
    # ---- 11. CI phases: each job in one phase; later-phase contexts report a fail-closed verdict ----
    check_phase_routing(
        workflows,
        {ctx for ctx, e in by_context.items() if e.get("disposition") == "gate"},
        errors,
    )
    # ---- 12. gate integrity: pull_request_target runs no head code; trust roots live ----
    check_pull_request_target(workflows, errors)
    check_trust_roots(errors)

    # ---- 13. push runs: every push commit gets its own concurrency group ----
    check_push_concurrency(workflows, errors)

    # ---- 14. one lock per dependency graph; Dependabot updates that lock ----
    check_one_lock_per_graph(errors)

    # ---- 15. one `ipe` build in ci.yml; its consumers need the producer ----
    check_one_ipe_build(workflows, errors)

    # ---- 16. a path-scoped job's scope covers every file it compiles ----
    check_scoped_package_coverage(workflows, errors)

    # ---- 17. a drift check also sees untracked generated files ----
    check_drift_sees_untracked(workflows, errors)

    # ---- 18. Dependabot's open update PRs fit the open-PR budget ----
    check_dependabot_pr_budget(errors)

    # ---- 19. Every workspace member inherits the workspace edition and lints ----
    check_workspace_inheritance(errors)

    # ---- 20. Every non-host test cell is run by the job that claims it ----
    check_test_claims(workflows, errors)

    # ---- 21. Every CI-tooling refusal suite runs in a required job ----
    check_ci_suites_required(workflows, entries, errors)

    # ---- 22. Every cargo feature is compiled by a required job ----
    check_feature_coverage(workflows, entries, errors)

    # ---- 23. ci.yml checks exactly the targets release.yml builds ----
    check_release_target_parity(workflows, errors)

    # ---- 24. every `with:` key is an input its pinned action declares ----
    check_action_inputs(workflows, local_actions, errors)

    # ---- 25. every wasm32 build and test set has a `-D warnings` lint leg ----
    check_wasm_clippy_legs(workflows, errors)

    # ---- 26. every runtime clippy row lints every target ----
    check_runtime_clippy_all_targets(workflows, entries, errors)

    # ---- 27. every apt package install runs the one apt action ----
    check_apt_one_path(workflows, errors)

    # ---- 28. the dependency scan's graph covers the release feature set ----
    check_deny_graph_covers_release(errors)

    # ---- 29. audit.toml ignores deny.toml's ids plus the lockfile-only ones ----
    check_audit_ignores_equal(errors)

    # ---- 30. the release feature spelling reaches the release graph ----
    check_release_feature_live(errors)

    # ---- 31. every `cargo deny check` fails on a stale exemption ----
    check_deny_refuses_stale_exemptions(workflows, entries, errors)

    # ---- 32. a gate audits the pinned set lockfile-wide; no internal entry
    # is left without an aggregator ----
    check_pinned_set_audited(workflows, typed_entries, errors)

    # ---- 33. deny.toml judges every emittable dependency, under the
    # consented licenses and whole-graph advisory scopes ----
    check_deny_judges_emittable(errors)

    # ---- 3. fail-closed dependency surfacing ----
    def surfaced_dispositions(job: Job) -> set[str]:
        """Dispositions of the manifest entries this job's outcome reaches."""
        disps: set[str] = set()
        for ctx in job.contexts:
            entry = by_context.get(ctx)
            if entry:
                disps.add(entry["disposition"])
        for entry in typed_entries:
            if entry.producer == job.workflow and job.job_id in entry.aggregates:
                disps.add(entry.disposition)
        return disps

    surfacing = {"gate": {"gate"}, "nightly-gate": {"gate", "nightly-gate"}}
    for job in jobs:
        direct = {by_context[c]["disposition"] for c in job.contexts if c in by_context}
        siblings = {j.job_id: j for j in jobs if j.workflow == job.workflow}
        for disp, allowed in surfacing.items():
            if disp not in direct:
                continue
            seen: set[str] = set()
            pending = list(job.needs)
            while pending:
                dep_id = pending.pop()
                if dep_id in seen:
                    continue
                seen.add(dep_id)
                dep = siblings.get(dep_id)
                if dep is None:
                    errors.append(f"{job.workflow}: job {job.job_id!r} needs unknown job {dep_id!r}")
                    continue
                if surfaced_dispositions(dep).isdisjoint(allowed):
                    errors.append(
                        f"{job.workflow}: {disp} {job.contexts[0]!r} needs {dep_id!r}, "
                        f"which surfaces in no {'/'.join(sorted(allowed))} context — its "
                        "failure would skip the gate, and a skipped required check "
                        "passes (fail-open)"
                    )
                pending.extend(dep.needs)

    # A manifest gate/nightly-gate that claims a live producer but is not
    # actually produced (an orphan the other way).  gate-external is excluded:
    # its whole purpose is to be required without a CI producer.
    for ctx, e in by_context.items():
        if e.get("internal"):
            continue
        if e["disposition"] in ("gate", "nightly-gate") and ctx not in produced:
            errors.append(
                f"{ctx!r}: disposition={e['disposition']} with producer "
                f"{e.get('producer')!r} but NO workflow produces this context "
                "(orphaned required context — wire it or set disposition:delete)"
            )

    # ---- 11. local gate: every `gate` declares one typed `local:` disposition,
    # and each local command mirrors its producer job's CI step ----
    import local_gate  # noqa: PLC0415  # sibling module; sys.path holds this dir

    local_gate.check_local_dispositions(entries, errors)

    # ---- 4. the committed required set is the manifest's derived set ----
    import check_required_set  # noqa: PLC0415  # sibling module; SSOT of the derivation

    try:
        derived = check_required_set.derive(manifest)
        with open(check_required_set.REQUIRED_SET, encoding="utf-8") as f:
            on_disk = check_required_set.parse_pairs(json.load(f), "ci/required-set.json")
    except (check_required_set.Refused, OSError, UnicodeDecodeError, ValueError) as e:
        errors.append(f"check 4: {e}")
    else:
        errors.extend(
            f"check 4: {line}"
            for line in check_required_set.diff(
                derived, on_disk, "ci/required-set.json",
                "regenerate it: python3 .github/ci/check_required_set.py --write",
            )
        )

    if errors:
        print("\nverify-manifest: FAIL\n", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(file=sys.stderr)
        return 1

    n_gate = sum(1 for e in entries if e["disposition"] == "gate")
    n_gate_ext = sum(1 for e in entries if e["disposition"] == "gate-external")
    n_nightly = sum(1 for e in entries if e["disposition"] == "nightly-gate")
    n_info = sum(1 for e in entries if e["disposition"] == "informational")
    n_del = sum(1 for e in entries if e["disposition"] == "delete")
    print(
        f"verify-manifest: OK — {len(entries)} checks classified "
        f"({n_gate} gate, {n_gate_ext} gate-external, {n_nightly} nightly-gate, "
        f"{n_info} informational, {n_del} delete); "
        f"{len(produced)} produced contexts, all covered."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
