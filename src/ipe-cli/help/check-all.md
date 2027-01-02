Run the whole project gate: format, types, lint, docs, build, then test.

```
ipe check all [<path>]
```

## Arguments

- `[<path>]` — a project directory, its package.ipe, or a module file under `src/` or `tests/` of the current directory's project (default: the current directory's project)

## Notes

- The gate stops at the first failing stage.
- A library builds no program, so its build stage is reported as skipped; an application has no exposed API, so its docs stage is reported as skipped.
- With `--fix`, type fixes are applied, then lint fixes, then formatting; then the whole gate runs read-only and sets the exit status. It never changes capabilities, the environment or doc comments.

## Options

- `[--fix]` — apply type, lint and format fixes before running the gate
- `[--json]` — emit one `ipe.cli.check-all/1` envelope on stdout (payload {"result":…}; non-zero exit at the first failing stage); not with --fix
