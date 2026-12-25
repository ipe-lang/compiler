Build and run the project's tests/Main.ipe, reporting pass/fail.

```
ipe test [<path>]
```

## Arguments

- `[<path>]` — a project directory, its package.ipe, or a module file under `src/` or `tests/` of the current directory's project, which selects that project (default: the current directory's project)

## Notes

- The tests always run from the project's tests/Main.ipe and build with its package.ipe settings, its database driver included.
- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.

## Options

- `[--json]` — emit one `ipe.cli.test/1` envelope on stdout (payload {"result":…}; non-zero exit on a failing case)
