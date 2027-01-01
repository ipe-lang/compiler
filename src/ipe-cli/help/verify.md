Run the whole project gate: format, type-check, build, then test. A library builds no program, so its build stage is reported as skipped.

```
ipe verify [<path>]
```

## Arguments

- `[<path>]` — a project directory, its package.ipe, or a module file under `src/` or `tests/` of the current directory's project (default: the current directory's project)

## Options

- `[--json]` — emit one `ipe.cli.verify/1` envelope on stdout (payload {"result":…}; non-zero exit at the first failing stage)
