Check a program for compile errors, without building or running it.

```
ipe type-check [<path>]
```

## Arguments

- `[<path>]` — a module file under `src/` or `tests/` of the current directory's project, a project directory, or a package.ipe (default: the current directory's project: every program it builds, then its test program `tests/Main.ipe` when present; nothing is built)

## Notes

- It checks what a build checks before it writes code: syntax, names, types, a `case` that misses a branch, constructs the compiler cannot translate, and that each program has a `main`.
- It does not run tests, check formatting or lint, or apply the settings of a delivery. `ipe verify` also checks formatting, builds, and runs the tests.

## Options

- `[--json]` — emit one JSON envelope: success on stdout, a diagnostic on stderr under `payload.diagnostic`
