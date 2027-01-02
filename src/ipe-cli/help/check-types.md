Check a program for compile errors, without building or running it.

```
ipe check types [<path>]
```

## Arguments

- `[<path>]` — a module file under `src/` or `tests/` of the current directory's project, a project directory, or a package.ipe (default: the current directory's project: every program it builds, then its test program `tests/Main.ipe` when present; nothing is built)

## Notes

- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.
- It checks what a build checks before it writes code: syntax, names, types, a `case` that misses a branch, constructs the compiler cannot translate, and that each program has a `main`.
- The program `ipe dev build` builds is also judged for its configured target, so what the browser or WASI cannot do is refused here: the browser for a project with a `wasm` block or a sole `client` delivery, else `IPE_TARGET`, else native. Every other program and the test program are judged for the native target.
- It does not run tests, or check formatting or lint. `ipe check all` also checks formatting, lint and docs, builds, and runs the tests.
- With `--fix`, the compiler's machine-applicable fixes are applied, each confirmed before it is written, and the edited file's prior bytes are kept in `.ipe-backup/`; then the same check runs and sets the exit status.
- With `--fix` and a module file, only that file is edited; an error in another file is reported with the command that fixes it.
- With `--fix` and no module file, every module under `src/` or `tests/` that owns a first error is fixed, each at most once; a dependency, stdlib or foreign-interface file is never edited.

## Options

- `[--fix]` — apply the machine-applicable fixes before checking
- `[--yes|-y]` — with --fix, apply every fix without per-edit confirmation
- `[--json]` — emit one `ipe.cli.check-types/1` envelope: success on stdout, a diagnostic on stderr under `payload.diagnostic`
- `[--plain]` — print `ok` on success, a diagnostic as plain lines on stderr
