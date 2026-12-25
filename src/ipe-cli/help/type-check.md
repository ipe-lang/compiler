Check a program through type inference and lowering, without building or running it.

```
ipe type-check [<path>]
```

## Arguments

- `[<path>]` — a module file under `src/` or `tests/` of the current directory's project, a project directory, or a package.ipe (default: the current directory's project: every program it builds, then its test program `tests/Main.ipe` when present; nothing is built)

## Options

- `[--json]` — emit one JSON envelope: success on stdout, a diagnostic on stderr under `payload.diagnostic`
