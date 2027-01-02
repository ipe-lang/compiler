Diagnose the build environment; `--fix` offers consent-gated setup.

```
ipe check health
```

## Notes

- Without `--fix` it only reads: it reports what is missing and changes nothing.
- With `--fix`, each suggested fix is asked for before it is applied, then the environment is checked again and the new report sets the exit status.
- With `--fix` and no terminal, nothing is applied unless `--yes` is given.

## Options

- `[--fix]` — apply the suggested fixes, asking before each one
- `[--yes|-y]` — with --fix, apply every suggested fix without prompting (for CI and provisioning)
- `[--plain]` — print one status record per line, flush-left; not with --fix
- `[--json]` — print the report as one `ipe.cli.check-health/1` envelope for jq; not with --fix

## Output

A report on stdout; in a project it also rates the AGENTS.md guide current, stale or missing and never edits it (`ipe upgrade --agents` refreshes it).
