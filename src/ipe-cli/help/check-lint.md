Run extensible static analysis over Ipê source (idiom, consistency, safety-by-convention).

```
ipe check lint [<path>]
```

## Arguments

- `[<path>]` — a module file of this project, whose findings alone are reported and fixed, or a project directory (default: the current directory's project: every module of `src/`, then every module of `tests/` the test program `tests/Main.ipe` sees, when it is present)

## Options

- `[--fix]` — apply every machine-applicable (semantics-preserving) fix, then report the findings left
- `[--json]` — emit one `ipe.cli.check-lint/1` envelope (payload {"findings":[…],"gate_tripped":…}); exit non-zero when the gate trips; not with --fix
- `[--plain]` — print one finding per line flush-left (severity:file:line:col: message, severity `warn` or `deny`), no decoration; not with --fix

## Notes

- `prim-param` — an exported signature takes a bare primitive where a stdlib entry function parses it inside
- `adjacent-bools` — two or more adjacent Bool parameters call sites cannot tell apart
- `wrapper-consistency` — a shape wrapped as a newtype by sibling APIs is left bare in one
- `unsafe-convention` — an unsafe* escape-hatch call, flagged so its use is deliberate and visible
- `prefer-pipeline` — a call chain nested two paren levels deep that reads clearer as a `|>` or `<|` pipe chain
- `unknown-suppression` — an inline `-- ipe-lint: allow` comment names a rule that does not exist
- `unused-imports` — an import declaration whose bound names never appear in the module body
- `unused-bindings` — a `let` binding whose name is never referenced in the enclosing scope
- `wrapper-consistency-cross` — a shape wrapped as a newtype by APIs in other modules is left bare here
- `no-silent-outline-none` — outline:none in a focus pseudo-class removes the keyboard focus indicator without a visible replacement
- `no-empty-icon-button-label` — a Ui.iconButton label that is empty or whitespace-only leaves the control nameless to assistive tech
- `multiline-lambda-arg` — a lambda spanning several lines passed inline as a call argument instead of bound by name
- `no-bool-literal-compare` — an `==` / `/=` comparison against a `True` / `False` literal
- `no-redundant-bool-if` — an `if` whose branches are both `Bool` literals, restating its condition
- `no-simple-let-body` — a `let` whose body only returns the name its last binding introduces
- `simplify-double-not` — `not (not x)`, which restates `x`
- `simplify-map-identity` — `List.map identity xs`, which restates `xs`
- `simplify-cons-append` — `[ a ] ++ xs`, which restates `a :: xs`
- `no-redundant-cons` — consing onto a list literal, which restates a longer list literal
- `no-redundant-concat` — `List.concat` / `String.concat` of a single-element list, which restates that element
- `no-missing-type-annotation` — a top-level declaration with no `: T` signature
- a project's `lint.ipe` sets each rule's severity (`allow`/`warn`/`deny`) by name; a source comment `-- ipe-lint: allow <rule>` (optionally followed by ` -- <reason>`) in the comment lines right above a declaration (its doc comment included, up to a blank line) suppresses that rule for the declaration; the full rule set, with fixability and examples, is `ipe doc guide:lint`
- a module that does not parse is reported with its parse diagnostic, and the run fails with nothing linted or rewritten
