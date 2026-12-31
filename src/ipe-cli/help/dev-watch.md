Rebuild and re-run a development build on every source change.

```
ipe dev watch [<dir>]
```

## Arguments

- `[<dir>]` — a project directory (default: the current directory)

## Notes

- `dev watch` serves the delivery declared in package.ipe and refuses a `web client` delivery, stated or declared, which has no server to restart: build it with `ipe dev build web client`.
- A change in a `depPath` library's `src/` or `package.ipe` rebuilds too.
- At start and on each change, `ipe.lock` included, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched, and `ipe.lock` is never written.

## Options

- @--out
- @--runtime
- `[--port <n>]` — serve on port <n> (default: 8000)
- `[--debugger]` — compile the in-app time-travelling debugger overlay into the served app
- `[--reset-state]` — force every returning session to a fresh init instead of preserving prior state
- @--quiet
