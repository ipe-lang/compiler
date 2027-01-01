Check a program for compile errors, without building or running it.

```
ipe type-check [<path>]
```

## Arguments

- `[<path>]` — a module file under `src/` or `tests/` of the current directory's project, a project directory, or a package.ipe (default: the current directory's project: every program it builds, then its test program `tests/Main.ipe` when present; nothing is built)

## Notes

- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.
- It checks what a build checks before it writes code: syntax, names, types, a `case` that misses a branch, constructs the compiler cannot translate, and that each program has a `main`.
- The program `ipe dev build` builds is also judged for its configured target, so what the browser or WASI cannot do is refused here: the browser for a project with a `wasm` block or a sole `client` delivery, else `IPE_TARGET`, else native. Every other program and the test program are judged for the native target.
- It does not run tests, or check formatting or lint. `ipe verify` also checks formatting, builds, and runs the tests.

## Options

- `[--json]` — emit one JSON envelope: success on stdout, a diagnostic on stderr under `payload.diagnostic`
