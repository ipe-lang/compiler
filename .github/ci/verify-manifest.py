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
     `WRITE_GRANTS` row, and a row nothing grants is refused as stale. A job
     `outputs:` value reads only step outputs, needed jobs' outputs and
     `github.event_name`, so no token or secret reaches another job through it.
  1. Every status context produced by .github/workflows/*.yml or *.yaml
     (matrix legs expanded) is present in the manifest.  An unclassified
     check is the exact "silent advisory red" this SSOT exists to forbid.
  2. Manifest self-consistency:
       - a known disposition (gate | nightly-gate | informational | delete);
       - `informational` entries name an `owner`;
       - an entry that `guards` a Security/Soundness/SEAL invariant is NOT
         `informational` (§0/§1/§3: a guarantee may not sit in an un-gated bucket);
       - a `nightly-gate` entry `guards` a Security/Soundness/SEAL/Correctness
         invariant (it holds every merge while red; a cost or drift report is
         `informational`);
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
     that prefix anywhere, each exactly `generate_wiring.watcher_job` as loaded —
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
      must be a push-triggered workflow. Every workflow- and job-level
      `concurrency:` also equals its `CONCURRENCY_SITES` row.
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
      succeeds (save check 9's release-only skip on a step of the job
      itself, which skips only on a release-only PR run) —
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
  33. deny.toml judges every dependency a workspace feature adds (the runtime's
      among them: an emitted program links those), under consented licenses.
      Every dependency edge a feature of a `[workspace].members` manifest turns
      on (`dep:x`, an implicit optional-dependency feature, `x/f`, `x?/f`) is
      turned on by `[graph].features`; a weak `x?/f` turns `x` on nowhere.  `[advisories]` holds
      only `ignore`, `unsound` and `unmaintained`, the two scopes `"all"`
      (cargo-deny's default reports them for workspace members' direct
      dependencies only).  `[licenses].allow` equals `DENY_LICENSE_ALLOW`
      and the `[[licenses.exceptions]]` are one `{ crate, allow }` entry
      per crate equal to `DENY_LICENSE_EXCEPTIONS`: a license allowance is
      a maintainer decision recorded in both places.
  34. The CI wiring `generate_wiring.py` writes from check-manifest.yml,
      deterministic-checks.json and test-claims.yml — the test watchers,
      `cancel-on-cheap-red`'s `needs:`, every phase-verdict aggregator, every
      wasm test count and `ci/required-set.json` — equals its generated
      text, and every generated region loads, as YAML reads the whole file,
      as exactly what its text generates — each generated job its mapping,
      `cancel-on-cheap-red`'s `needs:` its list (a key written beside a
      region joins it, which a text comparison of the region alone would
      miss).  It is `generate_wiring.plan`'s own verdict, so `--check` and
      this check cannot disagree.  A manifest entry's
      aggregator job is its `job:`, else its context.
  35. The `panic-scan` scan step, its local mirror and the `panic_scan` path
      scope cover `src/` and the `src/` of every root `Cargo.toml` member
      outside it.  A member outside `src/` keeps every production target
      under its own `src/` (no build script, no `lib`/`bin` path elsewhere),
      and no path dependency outside `src/` goes unlisted.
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
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from manifest_checks import registry  # noqa: E402  # the check package next to this entry point
from manifest_checks.model import Model  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.parse_args()

    model = Model.load()
    errors: list[str] = []
    for row in registry.rows():
        errors.extend(row.run(model))

    if errors:
        print("\nverify-manifest: FAIL\n", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(file=sys.stderr)
        return 1

    entries = model.entries
    n_gate = sum(1 for e in entries if e["disposition"] == "gate")
    n_gate_ext = sum(1 for e in entries if e["disposition"] == "gate-external")
    n_nightly = sum(1 for e in entries if e["disposition"] == "nightly-gate")
    n_info = sum(1 for e in entries if e["disposition"] == "informational")
    n_del = sum(1 for e in entries if e["disposition"] == "delete")
    print(
        f"verify-manifest: OK — {len(entries)} checks classified "
        f"({n_gate} gate, {n_gate_ext} gate-external, {n_nightly} nightly-gate, "
        f"{n_info} informational, {n_del} delete); "
        f"{len(model.produced)} produced contexts, all covered."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
