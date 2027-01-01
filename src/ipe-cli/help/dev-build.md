Compile a program to a native or WebAssembly development artifact, with Debug.* on.

```
ipe dev build [<dir>] [<shape>] [<runtime>] [<host>]
```

## Arguments

- `[<dir>]` — a project directory (default: the current directory)
- `[<shape>]` — derived from `main` and, if written, only cross-checked
- `[<runtime>]` — web only: `web` = served (served is the unnamed default, never written), `web client` = self-contained browser client (it derives the wasm target)
- `[<host>]` — web only: desktop/ios/android; a `desktop`/`ios`/`android` host lays out the app bundle for that host (a fast dev bundle; `release build` with the same delivery words produces the production distributable); `web client desktop` packs the wasm client into a native desktop shell that serves it from memory, with no server process

## Notes

- With no delivery args, `dev build` builds the one delivery declared in `ships` in package.ipe (the served default when `ships` is absent) and ignores its static or cross target; when `ships` declares several, it refuses and lists the command for each.
- `release build` builds every declared delivery.
- Delivery args select a subset or override for this invocation only and never edit package.ipe.
- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.

## Options

- @--out
- @--runtime
- `[--emit-ir]` — also emit the intermediate representation
- `[--fix]` — apply machine-applicable fixes before building
- @--static
- @--target
- @--allocator
- @--cfree
- `[--debugger]` — compile the in-app time-travelling debugger overlay into the built app
- @--quiet
- @--json

## Output

a native build lands the runnable binary at `out/bin/<project-name>` under the project (copied there within the build), so it is findable even when a shared `CARGO_TARGET_DIR` places cargo's own output outside the project. A `web client` build publishes the browser bundle at `out/www/`, beside the emitted crate at `out/rust/`.
