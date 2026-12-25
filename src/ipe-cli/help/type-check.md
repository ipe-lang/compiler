Check a program through type inference and lowering, without building or running it.

```
ipe type-check [<path>]
```

## Arguments

- `[<path>]` — a module file under `src/` or `tests/` of the current directory's project, a project directory, or a package.ipe (default: the current directory's project: every program it builds, then its test program `tests/Main.ipe` when present; nothing is built)

## Notes

- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.

## Options

- `[--json]` — emit one JSON envelope: success on stdout, a diagnostic on stderr under `payload.diagnostic`
