Build the production artifact (cached), then run exactly that artifact, jailed to its capabilities.

```
ipe release run [<dir>|<artifact-dir>] [<shape>] [<runtime>] [<host>]
```

## Arguments

- `[<dir>|<artifact-dir>]` — a project directory (default: the current directory), or a built artifact directory holding `ipe-wrapper`; an artifact directory runs as built, so it takes no build options
- `[<shape>]` — derived from `main` and, if written, only cross-checked
- `[<runtime>]` — web only: `web` = served (the unnamed default), `web client` = self-contained browser client
- `[<host>]` — web only: desktop, ios or android

## Notes

- Every run is confined: the default single binary jails itself, a bundle is verified against the floor embedded in its app and then jailed, and a pure-native binary runs jailed to its consented capabilities.
- With no delivery args, `release run` builds and runs the one delivery declared in `ships` in package.ipe (the served default when `ships` is absent); when `ships` declares several, it refuses and lists the command for each.
- A `web client` build (with or without `desktop`/`ios`/`android`) or a served `web desktop` bundle has no run form and is refused: build it with `ipe release build`.
- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.

## Options

- `[--out <dir>]` — put the artifact under <dir>/release/<delivery>/ (default: out/ in the project)
- `[--target <triple>]` — a musl-static native <triple> (default: x86_64-unknown-linux-musl). The browser bundle is `web client`, never a target; a `web client` or app-bundle delivery takes no target.
- `[--runtime <dir>]` — build against the Ipê runtime crate at <dir> (same as IPE_RUNTIME_DIR); a release refuses a runtime other than the embedded one
- `[-- <args>...]` — forward <args> to the artifact
