#!/usr/bin/env python3
"""Every tracked-tree walk in the repository, declared by its relation to PROSE.

`change_class.guard()` refuses a file its detector flags as a tree walk unless
the file has a row here, and refuses a row whose file no longer walks. Each row
records the walk's root in a comment; the row review checks it against the
code. The four declaration forms:

  * `AlwaysRun(job)`: the walk runs in a `ci.yml` job with no `if:` that is a
    required context, so no change can skip it;
  * `Gated(reads, skips)`: the walk runs in a tier a change can skip; `reads`
    is every path prefix it reads ('/'-terminated dirs, exact files, or
    `WHOLE_TREE`), `skips` the prefixes its code sets aside. A path covered by
    `reads` and not by `skips` is never PROSE;
  * `Bounded(roots)`: the walk stays under `roots`, none of which is PROSE or
    holds PROSE;
  * `Helper(idents)`: the file defines a walk primitive; every file naming an
    ident must have its own row.

Pure data: stdlib only, imported by `change_class.py` (and so materialised by
the nightly-green sparse checkout).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AlwaysRun:
    job: str


@dataclass(frozen=True)
class Gated:
    reads: tuple[str, ...]
    skips: tuple[str, ...]


@dataclass(frozen=True)
class Bounded:
    roots: tuple[str, ...]


@dataclass(frozen=True)
class Helper:
    idents: tuple[str, ...]


Declaration = AlwaysRun | Gated | Bounded | Helper

# A `Gated` read of every tracked path.
WHOLE_TREE = ""

# The PROSE set, as a walker that reads the whole tree sets it aside in code.
# `change_class.guard()` asserts it equal to `change_class.prose_entries()`;
# the Rust walkers read it through `e2e_support::prose`, which parses this one
# line, so it stays on one line.
ALL_PROSE = ("CONTRIBUTING.md", "LICENSE", "NOTICE", "docs/adr/", "docs/assets/", "misc/")

# The history and asset trees under docs/ that a docs/ walker sets aside.
DOCS_HISTORY = ("docs/adr/", "docs/assets/")

# Reads no repository path in any CI check: an operator tool run by no
# workflow, or a whole-set listing filtered to a name no PROSE path can carry
# (guard() refuses a non-prose suffix under a PROSE dir).
NO_PROSE_READ = Gated(reads=(), skips=())

WALKERS: dict[str, Declaration] = {
    # root: the tracked set; job step in artifact-guard.
    ".github/ci/artifact-guard.sh": AlwaysRun("artifact-guard"),
    # root: the PR diff and the tracked set; prose_guard.py in changes.
    ".github/ci/change_class.py": AlwaysRun("changes"),
    # root: the paths a drift assertion names; parsed in changes and artifact-guard.
    ".github/ci/drift_assertion.py": AlwaysRun("changes"),
    # root: the untracked set of the checkout; test_local_gate.py in artifact-guard.
    ".github/ci/local_gate.py": AlwaysRun("artifact-guard"),
    # root: the tracked set; verify-manifest.py in artifact-guard.
    ".github/ci/manifest_checks/one_lock.py": AlwaysRun("artifact-guard"),
    ".github/ci/manifest_checks/scoped_coverage.py": AlwaysRun("artifact-guard"),
    ".github/ci/manifest_checks/shared.py": AlwaysRun("artifact-guard"),
    ".github/ci/manifest_checks/test_claimed_tests.py": AlwaysRun("artifact-guard"),
    ".github/ci/manifest_checks/test_drift_untracked.py": AlwaysRun("artifact-guard"),
    # root: the manifest_checks/ package dir.
    ".github/ci/manifest_checks/testkit.py": Bounded((".github/ci/",)),
    ".github/ci/manifest_checks/trust_roots_live.py": AlwaysRun("artifact-guard"),
    # root: the tracked set (every byte); job step in artifact-guard.
    ".github/ci/repo_slug_drift.py": AlwaysRun("artifact-guard"),
    # root: scratch fixture trees; job steps in artifact-guard.
    ".github/ci/test_change_class.py": AlwaysRun("artifact-guard"),
    ".github/ci/test_local_gate.py": AlwaysRun("artifact-guard"),
    # root: the tracked set; job step in artifact-guard.
    ".github/ci/verify-manifest.py": AlwaysRun("artifact-guard"),
    # root: a scratch clone's editors/ tree.
    "editors/tests/configure-test.sh": Bounded(("editors/",)),
    # root: examples/ and src/stdlib/Ipe/ (PARITY_SCAN_ROOTS).
    "editors/tree-sitter-ipe/scripts/parity-check.sh": Bounded(("examples/", "src/stdlib/Ipe/")),
    # root: a fetched editors/ blob; no walk of this repository.
    "editors/zed/configure.sh": Bounded(("editors/",)),
    # root: src/runtime/rust/src/ (the manifests it reads are named files).
    "src/compiler/backend/rust/src/project/emitted_lint_level_tests.rs": Bounded(("src/runtime/rust/src/",)),
    # root: src/runtime/rust/src/.
    "src/compiler/backend/rust/src/project/vendored_feature_tests.rs": Bounded(("src/runtime/rust/src/",)),
    # root: the crate's src/.
    "src/compiler/backend/rust/tests/bound_render_only_scan.rs": Bounded(("src/compiler/backend/rust/",)),
    # no walk: D matches "find " and a test name ending `workspace()`.
    "src/compiler/backend/rust/tests/dep_manifest_selfcontained.rs": Bounded(("src/compiler/backend/rust/",)),
    # root: tests/golden/.
    "src/compiler/backend/rust/tests/emit_layout_normal_form.rs": Bounded(("tests/golden/",)),
    # root: the crate's src/.
    "src/compiler/backend/rust/tests/emitted_closure_inventory_scan.rs": Bounded(("src/compiler/backend/rust/",)),
    # root: the crate's src/.
    "src/compiler/backend/rust/tests/native_featureset_closure/runtime_items_agree.rs": Bounded(("src/compiler/backend/rust/",)),
    # root: the crate's src/.
    "src/compiler/backend/rust/tests/rust_literal_owner_scan.rs": Bounded(("src/compiler/backend/rust/",)),
    # roots: the crate's templates/ and src/compiler/ffi/src/.
    "src/compiler/backend/rust/tests/template_exit_funnel_scan.rs": Bounded(("src/compiler/backend/rust/", "src/compiler/ffi/")),
    # root: the crate's src/.
    "src/compiler/backend/rust/tests/user_local_escape_scan.rs": Bounded(("src/compiler/backend/rust/",)),
    # root: docs/topics/ (each `SeeExplain` topic's page).
    "src/compiler/diagnostics/src/diagnostic.rs": Gated(reads=("docs/topics/",), skips=()),
    # roots: src/ (Rust sources, help, templates, stdlib) and docs/ minus the
    # PROSE set (`outside_prose`, from `e2e_support::prose`).
    "src/compiler/diagnostics/tests/printed_codes_registered.rs": Gated(
        reads=("docs/", "src/"), skips=ALL_PROSE
    ),
    # root: src/compiler/diagnostics/tests/render_goldens/.
    "src/compiler/diagnostics/tests/render_goldens.rs": Bounded(("src/compiler/diagnostics/tests/render_goldens/",)),
    # root: the crate's src/.
    "src/compiler/fs_open/tests/regular_file_api_scan.rs": Bounded(("src/compiler/fs_open/",)),
    # root: src/runtime/rust/src/.
    "src/compiler/kernels/tests/kernel_row/runtime_bounds.rs": Bounded(("src/runtime/rust/",)),
    # root: src/runtime/rust/src/.
    "src/compiler/lower/src/lower.rs": Bounded(("src/runtime/rust/src/",)),
    # root: src/compiler/sandbox/src/.
    "src/compiler/sandbox/src/lib.rs": Bounded(("src/compiler/sandbox/src/",)),
    # no walk: D matches a `read_dir` needle; reads included sources.
    "src/compiler/sandbox/tests/freebsd_root_acts_scan/mod.rs": Bounded(("src/compiler/sandbox/",)),
    "src/compiler/sandbox/tests/vcs_metadata_handle_scan.rs": Bounded(("src/compiler/sandbox/",)),
    # root: src/stdlib/.
    "src/compiler/types/tests/stdlib_builtin_heads.rs": Bounded(("src/stdlib/",)),
    # roots: tests/fixtures/admission/ and scratch dirs.
    "src/ipe-cli/src/audit_native.rs": Bounded(("src/ipe-cli/", "tests/fixtures/admission/")),
    # root: src/ipe-cli/ sources and tests.
    "src/ipe-cli/src/coverage/columns_cli.rs": Bounded(("src/ipe-cli/",)),
    # roots: src/, tools/, and the `.sh`/`.bash` scripts directly in the
    # workspace root (install.sh).
    "src/ipe-cli/src/coverage/env_surface.rs": Bounded(("src/", "tools/", "install.sh")),
    # roots: runtime, sandbox and ffi sources; docs/reference/capabilities.md.
    "src/ipe-cli/src/coverage/foreign_surface.rs": Bounded(("src/", "docs/reference/capabilities.md")),
    # roots: docs/{constructs,idioms,topics,guide}/ (embedded and compared).
    "src/ipe-cli/src/doc_bundle.rs": Gated(
        reads=("docs/constructs/", "docs/guide/", "docs/idioms/", "docs/topics/"), skips=()
    ),
    # root: src/ipe-cli/src/.
    "src/ipe-cli/src/driver/commands.rs": Bounded(("src/ipe-cli/src/",)),
    # root: src/ipe-cli/src/.
    "src/ipe-cli/src/driver/fetch.rs": Bounded(("src/ipe-cli/src/",)),
    # roots: scratch dirs; no walk of this repository.
    "src/ipe-cli/src/driver/tests/mod.rs": Bounded(("src/ipe-cli/",)),
    # root: src/ipe-cli/help/.
    "src/ipe-cli/src/help.rs": Bounded(("src/ipe-cli/help/",)),
    # root: src/ipe-cli/src/.
    "src/ipe-cli/src/index.rs": Bounded(("src/ipe-cli/src/",)),
    # root: a user project; no walk of this repository.
    "src/ipe-cli/src/loose_file.rs": Bounded(("src/ipe-cli/",)),
    "src/ipe-cli/src/lsp.rs": Bounded(("src/ipe-cli/",)),
    # roots: docs/ minus its history trees (`markdown_files_under` sets them
    # aside), README.md, the CLI help pages and the message catalog.
    "src/ipe-cli/src/pack/mobile.rs": Gated(
        reads=("docs/", "README.md", "src/ipe-cli/help/", "src/ipe-cli/text/messages.md"),
        skips=DOCS_HISTORY,
    ),
    # no walk: D matches "find " in prose; reads src/stdlib/Ipe/Package.ipe.
    "src/ipe-cli/src/package_manifest.rs": Bounded(("src/ipe-cli/",)),
    # roots: src/compiler/backend/rust/ sources and templates.
    "src/ipe-cli/src/pinned_deps/tests/closure.rs": Bounded(("src/compiler/backend/rust/",)),
    # root: the crate's src/ (test module).
    "src/ipe-cli/src/program_name.rs": Bounded(("src/ipe-cli/",)),
    # root: a user project; no walk of this repository.
    "src/ipe-cli/src/project.rs": Bounded(("src/ipe-cli/",)),
    # root: tests/golden/.
    "src/ipe-cli/src/project_root/golden.rs": Bounded(("tests/golden/",)),
    # root: src/ipe-cli/src/.
    "src/ipe-cli/src/prompt_reply.rs": Bounded(("src/ipe-cli/src/",)),
    # root: a user project; no walk of this repository.
    "src/ipe-cli/src/publish.rs": Bounded(("src/ipe-cli/",)),
    # roots: every workspace member's src/ and the named template dirs.
    "src/ipe-cli/src/scratch.rs": Bounded(("src/", "tools/")),
    # root: src/ipe-cli/src/; the D hit is a user-facing message.
    "src/ipe-cli/src/text.rs": Bounded(("src/ipe-cli/",)),
    # roots: src, tools, examples, editors, tests (SCANNED_ROOTS); the
    # whole-set listing is filtered to `*.rs`, which no PROSE path carries.
    "src/ipe-cli/tests/argv_decode_scan.rs": Bounded(("src/", "tools/", "examples/", "editors/", "tests/")),
    # roots: scratch dirs and the cargo registry cache.
    "src/ipe-cli/tests/audit_native.rs": Bounded(("src/ipe-cli/",)),
    # root: the crate's src/.
    "src/ipe-cli/tests/cargo_profile_scan.rs": Bounded(("src/ipe-cli/",)),
    # root: the crate's src/.
    "src/ipe-cli/tests/cargo_step_scan.rs": Bounded(("src/ipe-cli/",)),
    # root: the whole tracked set minus PROSE (`scanned`, from `e2e_support::prose`).
    "src/ipe-cli/tests/child_runner_scan.rs": Gated(reads=(WHOLE_TREE,), skips=ALL_PROSE),
    # root: tests/golden/.
    "src/ipe-cli/tests/clean_vs_incremental_parity.rs": Bounded(("tests/golden/",)),
    # roots: the crate's help/ and a scratch dir.
    "src/ipe-cli/tests/doc_subcommand.rs": Bounded(("src/ipe-cli/",)),
    # root: src/ipe-cli/tests/.
    "src/ipe-cli/tests/e2e_scratch_dir_scan.rs": Bounded(("src/ipe-cli/tests/",)),
    # roots: src/compiler/db/src, src/ipe-cli/src, src/wasm/src (TREES).
    "src/ipe-cli/tests/emit_settings_scan.rs": Bounded(("src/compiler/db/src/", "src/ipe-cli/src/", "src/wasm/src/")),
    # root: the crate's src/.
    "src/ipe-cli/tests/emitted_cargo_build_scan.rs": Bounded(("src/ipe-cli/",)),
    # roots: src/ and tools/ (ROOTS), plus .gitignore.
    "src/ipe-cli/tests/env_read_scan.rs": Bounded(("src/", "tools/", ".gitignore")),
    # roots: examples/, the explain pages, docs/{constructs,idioms,topics,guide}/ (doc_corpora!).
    "src/ipe-cli/tests/explain_examples.rs": Bounded(("examples/", "src/", "docs/constructs/", "docs/idioms/", "docs/topics/", "docs/guide/")),
    # roots: the crate's src/ and the runtime's tests/support/.
    "src/ipe-cli/tests/format_width_scan.rs": Bounded(("src/ipe-cli/", "src/runtime/rust/")),
    # walks only its scratch project.
    "src/ipe-cli/tests/fuzz_templates/harness.rs": Bounded(("src/ipe-cli/",)),
    # root: tests/golden/.
    "src/ipe-cli/tests/g_core_data/golden_list_ops_wiring.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_core_data/golden_poly_fn_attr_list.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_db/golden_app_settings_front_door.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_db/golden_i177_db_get_false_positive.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_issues/golden_i101_color_seal.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_issues/golden_i121_curried_seal.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_issues/golden_i142_access_copy_elision.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_issues/golden_i3332_stored_fn_kernel_args.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_issues/golden_i963_retry_policy_field_access_ice.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_misc/golden_email_send_nominal_fold_seal.rs": Bounded(("tests/golden/",)),
    # roots: the crate's tests/ and tests/golden/.
    "src/ipe-cli/tests/g_misc/golden_harness_coverage.rs": Bounded(("src/ipe-cli/", "tests/golden/")),
    "src/ipe-cli/tests/g_misc/golden_lazy_emit_seal.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_misc/golden_multi_mod_split_pilot.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_misc/golden_region_seal.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_record_generic/golden_csv_record_nominal_fold_seal.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_record_generic/golden_runtime_shape_fold_seal.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/g_stdui/golden_stdui_input.rs": Bounded(("tests/golden/",)),
    "src/ipe-cli/tests/golden_ffi_transparent_import_seal.rs": Bounded(("tests/golden/",)),
    # roots: src, tools, examples (the listing's pathspec).
    "src/ipe-cli/tests/home_read_scan.rs": Bounded(("src/", "tools/", "examples/")),
    # roots: src, tools, examples, editors (the listing's pathspec).
    "src/ipe-cli/tests/html_entity_owner_scan.rs": Bounded(("src/", "tools/", "examples/", "editors/")),
    # root: docs/topics/shapes.md (one named page); the walks are scratch dirs.
    "src/ipe-cli/tests/init_subcommand.rs": Gated(reads=("docs/topics/shapes.md",), skips=()),
    # roots: install.sh and a scratch dir.
    "src/ipe-cli/tests/install_messages.rs": Bounded(("install.sh", "src/ipe-cli/")),
    # roots: README.md and a scratch dir.
    "src/ipe-cli/tests/install_messages/fetch.rs": Bounded(("README.md", "src/ipe-cli/")),
    # roots: install.sh and README.md.
    "src/ipe-cli/tests/install_style_drift.rs": Bounded(("install.sh", "README.md", "src/ipe-cli/")),
    # root: src/runtime/rust/ (RUNTIME_ROOT).
    "src/ipe-cli/tests/lenient_decode_scan.rs": Bounded(("src/runtime/rust/", "src/ipe-cli/")),
    # no walk: D matches "find " in assertion text.
    "src/ipe-cli/tests/live_e2e.rs": Bounded(("src/ipe-cli/",)),
    # roots: src, tools, examples, editors (the listing's pathspec).
    "src/ipe-cli/tests/lsp_degraded_scan.rs": Bounded(("src/", "tools/", "examples/", "editors/")),
    # root: tests/golden/.
    "src/ipe-cli/tests/native_emit_corpus_sweep.rs": Bounded(("tests/golden/",)),
    # root: the crate's src/.
    "src/ipe-cli/tests/out_target_inventory.rs": Bounded(("src/ipe-cli/",)),
    # root: the crate's src/.
    "src/ipe-cli/tests/output_marker_scan.rs": Bounded(("src/ipe-cli/",)),
    "src/ipe-cli/tests/per_module_typecheck_parity.rs": Bounded(("tests/golden/",)),
    # root: the crate's src/.
    "src/ipe-cli/tests/raw_print_ratchet.rs": Bounded(("src/ipe-cli/",)),
    "src/ipe-cli/tests/render_layout_budget.rs": Bounded(("tests/golden/",)),
    # roots: src/ipe-cli, docs/guide, docs/topics, README.md, examples.
    "src/ipe-cli/tests/retired_delivery_words_scan.rs": Gated(
        reads=("src/", "README.md", "docs/guide/", "docs/topics/", "examples/"), skips=()
    ),
    # roots: src/ipe-cli/src, tools/e2e-support/src, tools/regen-goldens/src
    # (TREES) and the workspace members' src/.
    "src/ipe-cli/tests/runtime_resolver_scan.rs": Bounded(("src/", "tools/")),
    # root: docs/guide/.
    "src/ipe-cli/tests/source_scans/docs_single_source.rs": Bounded(("docs/guide/",)),
    # root: the manifests and modules under examples/ffi/.
    "src/ipe-cli/tests/source_scans/example_grants.rs": Bounded(("examples/ffi/",)),
    # roots: messages.md, examples/ffi/ READMEs, the explain pages.
    "src/ipe-cli/tests/source_scans/examples_remedy.rs": Bounded(("src/", "examples/")),
    # roots: the compiler sources and the same user-facing text as module_names.
    "src/ipe-cli/tests/source_scans/ffi_snippets.rs": Bounded(
        ("src/", "docs/guide/", "docs/topics/", "docs/idioms/", "README.md")
    ),
    # roots: the explain pages, CLI text, help and templates, stdlib sources,
    # docs/{guide,topics,idioms}, README.md, and the compiler, CLI, runtime and
    # LSP sources.
    "src/ipe-cli/tests/source_scans/module_names.rs": Bounded(
        ("src/", "docs/guide/", "docs/topics/", "docs/idioms/", "README.md")
    ),
    # root: src/compiler/lower/src/.
    "src/ipe-cli/tests/source_scans/lower_span_homing.rs": Bounded(("src/compiler/lower/",)),
    # root: src/runtime/rust/src/.
    "src/ipe-cli/tests/source_scans/request_target_log.rs": Bounded(("src/runtime/rust/",)),
    # root: src/runtime/rust/src/.
    "src/ipe-cli/tests/source_scans/strict_json_decode.rs": Bounded(("src/runtime/rust/",)),
    # whole-set listing filtered to `*Cargo.lock`.
    "src/ipe-cli/tests/static_emit.rs": NO_PROSE_READ,
    # root: tests/golden/.
    "src/ipe-cli/tests/support/mod.rs": Bounded(("tests/golden/",)),
    # roots: the installers, the pin, README.md and the served docs dirs.
    "src/ipe-cli/tests/source_scans/toolchain_floor.rs": Bounded(
        ("install.sh", "install.bat", "rust-toolchain.toml", "README.md",
         "docs/constructs/", "docs/idioms/", "docs/topics/", "docs/guide/")
    ),
    # roots: src/ and tools/ (ROOTS), plus .gitignore.
    "src/ipe-cli/tests/tool_path_scan.rs": Bounded(("src/", "tools/", ".gitignore")),
    # root: the crate's src/.
    "src/ipe-cli/tests/usage_route_scan.rs": Bounded(("src/ipe-cli/",)),
    # root: the crate's src/.
    "src/ipe-cli/tests/user_file_write_scan.rs": Bounded(("src/ipe-cli/",)),
    # roots: SCANNED_TREES, docs/{guide,reference,idioms,topics,constructs}
    # and the SCANNED_ROOT_FILES; PROSE (`scope_of`, from `e2e_support::prose`)
    # and every other tracked path is set aside.
    "src/ipe-cli/tests/verb_prose_ratchet.rs": Gated(
        reads=(
            "src/",
            "tests/",
            "examples/",
            "tools/",
            ".github/",
            "editors/",
            "packages/",
            ".config/",
            ".cargo/",
            "docs/constructs/",
            "docs/guide/",
            "docs/idioms/",
            "docs/reference/",
            "docs/topics/",
            "AGENTS.md",
            "PRINCIPLES.md",
            "README.md",
            "install.sh",
        ),
        skips=(),
    ),
    # roots: examples/wasm/hydration/ and the emitted out dir.
    "src/ipe-cli/tests/wasm_target_gate.rs": Bounded(("examples/wasm/", "src/ipe-cli/")),
    # roots: the compiler, lsp and cli source trees (ROOTS).
    "src/ipe-cli/tests/wildcard_spelling_scan.rs": Bounded(("src/",)),
    # writes docs/reference/; reads named root files only.
    "src/ipe-docs/src/bin/gen_requirements_docs.rs": Bounded(("src/ipe-docs/",)),
    "src/ipe-docs/src/bin/gen_stdlib_docs.rs": Bounded(("src/ipe-docs/",)),
    # roots: src/compiler/diagnostics/explain/ and docs/constructs/.
    "src/ipe-docs/src/lib.rs": Gated(reads=("src/compiler/diagnostics/explain/", "docs/constructs/"), skips=()),
    # roots: src, examples, tools, tests, packages.
    "src/ipe-fmt/tests/corpus_fixed_point.rs": Bounded(("src/", "examples/", "tools/", "tests/", "packages/")),
    # root: src/lsp/features/src/.
    "src/lsp/features/src/offset.rs": Bounded(("src/lsp/features/src/",)),
    # roots: src/stdlib/ and examples/.
    "src/lsp/features/tests/completion_context.rs": Bounded(("src/stdlib/", "examples/")),
    # root: src/lsp/features/src/.
    "src/lsp/features/tests/panic_guard.rs": Bounded(("src/lsp/features/src/",)),
    # root: each src/lsp/*/src/.
    "src/lsp/server/tests/compile_stack.rs": Bounded(("src/lsp/",)),
    # root: src/runtime/rust/src/.
    "src/runtime/rust/src/auth.rs": Bounded(("src/runtime/rust/src/",)),
    # root: src/runtime/rust/src/ (D's "docs" is a SQL table name).
    "src/runtime/rust/src/db.rs": Bounded(("src/runtime/rust/src/",)),
    "src/runtime/rust/src/env_registry/mod.rs": Bounded(("src/runtime/rust/src/",)),
    "src/runtime/rust/src/error.rs": Bounded(("src/runtime/rust/src/",)),
    "src/runtime/rust/src/system.rs": Bounded(("src/runtime/rust/src/",)),
    "src/runtime/rust/src/tea.rs": Bounded(("src/runtime/rust/src/",)),
    "src/runtime/rust/src/web/mod.rs": Bounded(("src/runtime/rust/src/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/calling_convention.rs": Bounded(("src/runtime/rust/",)),
    # roots: the crate's src/, the backend's src/ and templates/, Cargo.lock.
    "src/runtime/rust/tests/entropy_site_inventory.rs": Bounded(("src/runtime/rust/", "src/compiler/backend/rust/", "Cargo.lock")),
    # root: the crate's src/.
    "src/runtime/rust/tests/env_scans/ceiling_declaration.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/env_scans/no_color_reader.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/env_scans/wasm_base.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/env_scans/web_base.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/error_bridge_scan.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/format_width_scan.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/json_depth_stack_safety.rs": Bounded(("src/runtime/rust/",)),
    # roots: the crate's src/ and src/stdlib/.
    "src/runtime/rust/tests/like_prefix_single_renderer.rs": Bounded(("src/runtime/rust/", "src/stdlib/")),
    # root: the crate's src/.
    "src/runtime/rust/tests/limit_message_kind.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/listen_site_inventory.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/no_panicking_print_macro.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/no_ungated_dial.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/posture_read_inventory.rs": Bounded(("src/runtime/rust/",)),
    # roots: the crate's src/, src/compiler/backend/, tests/golden/.
    "src/runtime/rust/tests/secret_debug_scan.rs": Bounded(("src/runtime/rust/", "src/compiler/backend/", "tests/golden/")),
    # root: the crate's src/.
    "src/runtime/rust/tests/serde_error_text_scan.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/sql_safe_single_site.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/startup_fact_single_emitter.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/store_write_outcome_scan.rs": Bounded(("src/runtime/rust/",)),
    # roots: the crate's src/ and the backend's templates/.
    "src/runtime/rust/tests/symbol_resolution.rs": Bounded(("src/runtime/rust/", "src/compiler/backend/rust/")),
    # root: the crate's src/.
    "src/runtime/rust/tests/sync_bound_registry.rs": Bounded(("src/runtime/rust/",)),
    # root: the crate's src/.
    "src/runtime/rust/tests/unwind_boundary_scan.rs": Bounded(("src/runtime/rust/",)),
    # roots: the crate's tests/ and .github/ci/test-claims.yml.
    "src/runtime/rust/tests/wasm_cell_scan.rs": Bounded(("src/runtime/rust/", ".github/ci/test-claims.yml")),
    # root: src/stdlib/Ipe/.
    "src/stdlib/src/lib.rs": Bounded(("src/stdlib/Ipe/",)),
    # roots: .config/nextest.toml and the isolated target dirs.
    "tools/e2e-support/src/target.rs": Bounded((".config/", "tools/e2e-support/")),
    # roots: src, tools (ROOTS).
    "tools/e2e-support/tests/suite/crate_scope_scan.rs": Bounded(("src/", "tools/")),
    # root: a rustdoc JSON output dir; no walk of this repository.
    "tools/ipe-ffi-inspector/src/main.rs": Bounded(("tools/ipe-ffi-inspector/",)),
    # operator tool, run by no workflow: walks the repository it is pointed at.
    "tools/ipe-index/src/diff.rs": NO_PROSE_READ,
    # root: tools/ipe-index/src/.
    "tools/ipe-index/src/extractor_digest.rs": Bounded(("tools/ipe-index/",)),
    "tools/ipe-index/src/main.rs": NO_PROSE_READ,
    "tools/ipe-index/src/refusal.rs": NO_PROSE_READ,
    "tools/ipe-index/src/walk.rs": NO_PROSE_READ,
    # root: src/.
    "tools/panic-scan/src/manifest.rs": Bounded(("src/",)),
    # roots: four named src/ files and the crate's src/.
    "tools/panic-scan/tests/depth_ceiling.rs": Bounded(("src/", "tools/panic-scan/")),
    # root: the crate's fixtures/.
    "tools/panic-scan/tests/exit_codes.rs": Bounded(("tools/panic-scan/",)),
    # root: src/ipe-cli/tests/golden/cli/ (writes; D matches its docs).
    "tools/regen-cli-transcripts/src/main.rs": Bounded(("src/ipe-cli/tests/golden/",)),
    # root: tests/golden/.
    "tools/regen-goldens/src/main.rs": Bounded(("tests/golden/",)),
    # whole-set listing minus PROSE (`discover` sets it aside), then the
    # `e2e.json` contracts it finds.
    "tools/scripts/example-contract.py": Gated(reads=(WHOLE_TREE,), skips=ALL_PROSE),
    # reads only its argument paths; guard()'s drift-assertion scan holds them off PROSE.
    "tools/scripts/generated-unchanged.sh": NO_PROSE_READ,
    # whole-set listing filtered to `package.ipe`.
    "tools/scripts/ipe-fmt-check.py": NO_PROSE_READ,
    # roots: IPE_STDLIB_DIRS (src/stdlib, and ipe-stdlib once it is tracked)
    # and the example dirs it is given.
    "tools/scripts/lib/examples.sh": Bounded(("examples/", "src/stdlib/")),
    # defines the walk primitive; callers carry their own rows.
    "tools/scripts/lib/require-tool.sh": Helper(("enumerate_files",)),
    # parses `git diff` text it is handed; no walk.
    "tools/scripts/test-id-map.py": NO_PROSE_READ,
    # roots: tools/scripts and .github/ci (the listing's pathspec).
    "tools/scripts/tests/test-pinned-toolchain.sh": Bounded(("tools/scripts/", ".github/ci/")),
    # root: scratch fixture dirs.
    "tools/scripts/tests/test-require-tool.sh": Bounded(("tools/scripts/",)),
    # roots: tools/scripts and .github/ci (the listing's pathspec).
    "tools/scripts/tests/test-shared-tmp-paths.sh": Bounded(("tools/scripts/", ".github/ci/")),
}


def gated_reads() -> tuple[str, ...]:
    """The union of every `Gated` declaration's read prefixes, sorted."""
    return tuple(sorted({r for d in WALKERS.values() if isinstance(d, Gated) for r in d.reads}))
